//! Hardware H.264 encoding on Linux through VA-API: Intel (iHD / i965 drivers) and AMD
//! (Mesa radeonsi), or any other driver that offers an H.264 encode entrypoint.
//! (nvidia-vaapi-driver only decodes, so NVIDIA GPUs keep using OpenH264.)
//!
//! libva is loaded at run time with dlopen, so a host without it, without a GPU or
//! without a driver still starts and simply uses OpenH264. The declarations below are
//! the small part of libva 2.x (`va.h`, `va_drm.h`, `va_enc_h264.h`) this file needs;
//! libva keeps these structures ABI-stable within 2.x, and the `layout` test checks
//! their sizes and key offsets against the C headers.
//!
//! The stream matches the other encoders, so any client can decode it: Annex B, no
//! B-frames, one reference frame, SPS/PPS in front of every keyframe. The driver writes
//! the SPS/PPS itself (no packed headers); they are cached and put back in front of any
//! forced keyframe that arrives without them, and an encoder whose driver writes none
//! fails, which sends the host to OpenH264. Each call uploads one frame (NV12, the same
//! BT.601 matrix OpenH264 uses), encodes it and waits for the result, so exactly one
//! frame is in flight. Rate control is VBR capped at the target (CBR when the driver has
//! no VBR), never skipping frames or stuffing bits, and the bitrate can change at any
//! time without a new keyframe.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr::{null_mut, NonNull};
use std::sync::OnceLock;

use anyhow::{anyhow, bail, Context, Result};
use libloading::Library;

use crate::codec::H264Frame;
use crate::video::{bgrx_to_nv12, has_nal, parameter_sets, HwEncoder};

// ---- libva declarations (values checked against libva 2.20's headers) ----

type VADisplay = *mut c_void;
type VAStatus = c_int;
/// Surface, config, context, buffer and image ids are all `unsigned int`.
type VAID = c_uint;

const VA_STATUS_SUCCESS: VAStatus = 0;
const VA_STATUS_ERROR_UNIMPLEMENTED: VAStatus = 0x14;
const VA_INVALID_ID: VAID = 0xFFFF_FFFF;

const PROFILE_H264_MAIN: c_int = 6;
const PROFILE_H264_HIGH: c_int = 7;
const PROFILE_H264_CONSTRAINED_BASELINE: c_int = 13;
const ENTRYPOINT_ENC_SLICE: c_int = 6;
/// Intel's low-power (fixed-function) encoder; newer GPUs only have this one.
const ENTRYPOINT_ENC_SLICE_LP: c_int = 8;

const ATTRIB_RT_FORMAT: c_int = 0;
const ATTRIB_RATE_CONTROL: c_int = 5;
const ATTRIB_NOT_SUPPORTED: u32 = 0x8000_0000;
const RT_FORMAT_YUV420: u32 = 1;
const RC_CBR: u32 = 2;
const RC_VBR: u32 = 4;
const FOURCC_NV12: u32 = u32::from_le_bytes(*b"NV12");
const LSB_FIRST: u32 = 1;
const PROGRESSIVE: c_int = 1;

const PICTURE_H264_INVALID: u32 = 1;
const PICTURE_H264_SHORT_TERM_REFERENCE: u32 = 8;

const BUFFER_CODED: c_int = 21;
const BUFFER_SEQUENCE: c_int = 22;
const BUFFER_PICTURE: c_int = 23;
const BUFFER_SLICE: c_int = 24;
const BUFFER_MISC: c_int = 27;
const MISC_FRAME_RATE: u32 = 0;
const MISC_RATE_CONTROL: u32 = 1;
const MISC_HRD: u32 = 5;
const CODED_SLICE_OVERFLOW: u32 = 0x200;

/// H.264 slice types as the slice parameters take them.
const SLICE_P: u8 = 0;
const SLICE_I: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct VAConfigAttrib {
    kind: c_int,
    value: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAImageFormat {
    fourcc: u32,
    byte_order: u32,
    bits_per_pixel: u32,
    depth: u32,
    red_mask: u32,
    green_mask: u32,
    blue_mask: u32,
    alpha_mask: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VAImage {
    image_id: VAID,
    format: VAImageFormat,
    buf: VAID,
    width: u16,
    height: u16,
    data_size: u32,
    num_planes: u32,
    pitches: [u32; 3],
    offsets: [u32; 3],
    num_palette_entries: i32,
    entry_bytes: i32,
    component_order: [i8; 4],
    va_reserved: [u32; 4],
}

#[repr(C)]
struct VACodedBufferSegment {
    size: u32,
    bit_offset: u32,
    status: u32,
    reserved: u32,
    buf: *mut c_void,
    next: *mut VACodedBufferSegment,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VAPictureH264 {
    picture_id: VAID,
    frame_idx: u32,
    flags: u32,
    top_field_order_cnt: i32,
    bottom_field_order_cnt: i32,
    va_reserved: [u32; 4],
}

impl VAPictureH264 {
    const INVALID: Self = VAPictureH264 {
        picture_id: VA_INVALID_ID,
        frame_idx: 0,
        flags: PICTURE_H264_INVALID,
        top_field_order_cnt: 0,
        bottom_field_order_cnt: 0,
        va_reserved: [0; 4],
    };
}

#[repr(C)]
struct VAEncSequenceParameterBufferH264 {
    seq_parameter_set_id: u8,
    level_idc: u8,
    intra_period: u32,
    intra_idr_period: u32,
    ip_period: u32,
    bits_per_second: u32,
    max_num_ref_frames: u32,
    picture_width_in_mbs: u16,
    picture_height_in_mbs: u16,
    /// Bit fields: chroma_format_idc 0-1, frame_mbs_only 2, mb_adaptive_frame_field 3,
    /// seq_scaling_matrix_present 4, direct_8x8_inference 5, log2_max_frame_num_minus4
    /// 6-9, pic_order_cnt_type 10-11, log2_max_pic_order_cnt_lsb_minus4 12-15,
    /// delta_pic_order_always_zero 16.
    seq_fields: u32,
    bit_depth_luma_minus8: u8,
    bit_depth_chroma_minus8: u8,
    num_ref_frames_in_pic_order_cnt_cycle: u8,
    offset_for_non_ref_pic: i32,
    offset_for_top_to_bottom_field: i32,
    offset_for_ref_frame: [i32; 256],
    frame_cropping_flag: u8,
    frame_crop_left_offset: u32,
    frame_crop_right_offset: u32,
    frame_crop_top_offset: u32,
    frame_crop_bottom_offset: u32,
    vui_parameters_present_flag: u8,
    /// Bit fields: aspect_ratio_info_present 0, timing_info_present 1,
    /// bitstream_restriction 2, log2_max_mv_length_horizontal 3-7, ..._vertical 8-12,
    /// fixed_frame_rate 13, low_delay_hrd 14, motion_vectors_over_pic_boundaries 15.
    vui_fields: u32,
    aspect_ratio_idc: u8,
    sar_width: u32,
    sar_height: u32,
    num_units_in_tick: u32,
    time_scale: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
struct VAEncPictureParameterBufferH264 {
    curr_pic: VAPictureH264,
    reference_frames: [VAPictureH264; 16],
    coded_buf: VAID,
    pic_parameter_set_id: u8,
    seq_parameter_set_id: u8,
    last_picture: u8,
    frame_num: u16,
    pic_init_qp: u8,
    num_ref_idx_l0_active_minus1: u8,
    num_ref_idx_l1_active_minus1: u8,
    chroma_qp_index_offset: i8,
    second_chroma_qp_index_offset: i8,
    /// Bit fields: idr_pic 0, reference_pic 1-2, entropy_coding_mode 3, weighted_pred 4,
    /// weighted_bipred_idc 5-6, constrained_intra_pred 7, transform_8x8_mode 8,
    /// deblocking_filter_control_present 9, ...
    pic_fields: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
struct VAEncSliceParameterBufferH264 {
    macroblock_address: u32,
    num_macroblocks: u32,
    macroblock_info: VAID,
    slice_type: u8,
    pic_parameter_set_id: u8,
    idr_pic_id: u16,
    pic_order_cnt_lsb: u16,
    delta_pic_order_cnt_bottom: i32,
    delta_pic_order_cnt: [i32; 2],
    direct_spatial_mv_pred_flag: u8,
    num_ref_idx_active_override_flag: u8,
    num_ref_idx_l0_active_minus1: u8,
    num_ref_idx_l1_active_minus1: u8,
    ref_pic_list0: [VAPictureH264; 32],
    ref_pic_list1: [VAPictureH264; 32],
    luma_log2_weight_denom: u8,
    chroma_log2_weight_denom: u8,
    luma_weight_l0_flag: u8,
    luma_weight_l0: [i16; 32],
    luma_offset_l0: [i16; 32],
    chroma_weight_l0_flag: u8,
    chroma_weight_l0: [[i16; 2]; 32],
    chroma_offset_l0: [[i16; 2]; 32],
    luma_weight_l1_flag: u8,
    luma_weight_l1: [i16; 32],
    luma_offset_l1: [i16; 32],
    chroma_weight_l1_flag: u8,
    chroma_weight_l1: [[i16; 2]; 32],
    chroma_offset_l1: [[i16; 2]; 32],
    cabac_init_idc: u8,
    slice_qp_delta: i8,
    disable_deblocking_filter_idc: u8,
    slice_alpha_c0_offset_div2: i8,
    slice_beta_offset_div2: i8,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Default)]
struct VAEncMiscParameterRateControl {
    bits_per_second: u32,
    target_percentage: u32,
    window_size: u32,
    initial_qp: u32,
    min_qp: u32,
    basic_unit_size: u32,
    /// Bit fields: reset 0, disable_frame_skip 1, disable_bit_stuffing 2, ...
    rc_flags: u32,
    icq_quality_factor: u32,
    max_qp: u32,
    quality_factor: u32,
    target_frame_size: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Default)]
struct VAEncMiscParameterFrameRate {
    framerate: u32,
    framerate_flags: u32,
    va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Default)]
struct VAEncMiscParameterHRD {
    initial_buffer_fullness: u32,
    buffer_size: u32,
    va_reserved: [u32; 4],
}

type MessageCallback = unsafe extern "C" fn(*mut c_void, *const c_char);

/// The libva entry points, resolved once from `libva.so.2` and `libva-drm.so.2`.
struct Va {
    get_display_drm: unsafe extern "C" fn(c_int) -> VADisplay,
    initialize: unsafe extern "C" fn(VADisplay, *mut c_int, *mut c_int) -> VAStatus,
    terminate: unsafe extern "C" fn(VADisplay) -> VAStatus,
    error_str: unsafe extern "C" fn(VAStatus) -> *const c_char,
    query_vendor_string: unsafe extern "C" fn(VADisplay) -> *const c_char,
    max_num_entrypoints: unsafe extern "C" fn(VADisplay) -> c_int,
    query_config_entrypoints: unsafe extern "C" fn(VADisplay, c_int, *mut c_int, *mut c_int) -> VAStatus,
    get_config_attributes: unsafe extern "C" fn(VADisplay, c_int, c_int, *mut VAConfigAttrib, c_int) -> VAStatus,
    create_config: unsafe extern "C" fn(VADisplay, c_int, c_int, *mut VAConfigAttrib, c_int, *mut VAID) -> VAStatus,
    destroy_config: unsafe extern "C" fn(VADisplay, VAID) -> VAStatus,
    create_surfaces: unsafe extern "C" fn(VADisplay, c_uint, c_uint, c_uint, *mut VAID, c_uint, *mut c_void, c_uint) -> VAStatus,
    destroy_surfaces: unsafe extern "C" fn(VADisplay, *mut VAID, c_int) -> VAStatus,
    create_context: unsafe extern "C" fn(VADisplay, VAID, c_int, c_int, c_int, *mut VAID, c_int, *mut VAID) -> VAStatus,
    destroy_context: unsafe extern "C" fn(VADisplay, VAID) -> VAStatus,
    create_buffer: unsafe extern "C" fn(VADisplay, VAID, c_int, c_uint, c_uint, *mut c_void, *mut VAID) -> VAStatus,
    destroy_buffer: unsafe extern "C" fn(VADisplay, VAID) -> VAStatus,
    map_buffer: unsafe extern "C" fn(VADisplay, VAID, *mut *mut c_void) -> VAStatus,
    unmap_buffer: unsafe extern "C" fn(VADisplay, VAID) -> VAStatus,
    begin_picture: unsafe extern "C" fn(VADisplay, VAID, VAID) -> VAStatus,
    render_picture: unsafe extern "C" fn(VADisplay, VAID, *mut VAID, c_int) -> VAStatus,
    end_picture: unsafe extern "C" fn(VADisplay, VAID) -> VAStatus,
    sync_surface: unsafe extern "C" fn(VADisplay, VAID) -> VAStatus,
    derive_image: unsafe extern "C" fn(VADisplay, VAID, *mut VAImage) -> VAStatus,
    create_image: unsafe extern "C" fn(VADisplay, *mut VAImageFormat, c_int, c_int, *mut VAImage) -> VAStatus,
    destroy_image: unsafe extern "C" fn(VADisplay, VAID) -> VAStatus,
    put_image: unsafe extern "C" fn(VADisplay, VAID, VAID, c_int, c_int, c_uint, c_uint, c_int, c_int, c_uint, c_uint) -> VAStatus,
    /// libva 2.9+: sync with a timeout, so a hung GPU can't stall the viewer forever.
    sync_surface2: Option<unsafe extern "C" fn(VADisplay, VAID, u64) -> VAStatus>,
    set_error_callback: Option<unsafe extern "C" fn(VADisplay, Option<MessageCallback>, *mut c_void) -> Option<MessageCallback>>,
    set_info_callback: Option<unsafe extern "C" fn(VADisplay, Option<MessageCallback>, *mut c_void) -> Option<MessageCallback>>,
    _va: Library,
    _drm: Library,
}

/// # Safety
/// `T` must be the function pointer type of the C symbol `name`.
unsafe fn sym<T: Copy>(lib: &Library, name: &str) -> Result<T> {
    let mut n = name.as_bytes().to_vec();
    n.push(0);
    Ok(*lib.get::<T>(&n).with_context(|| format!("libva has no {name}"))?)
}

/// libva, loaded on first use (and only once, whether that worked or not).
fn library() -> Result<&'static Va> {
    static VA: OnceLock<Result<Va, String>> = OnceLock::new();
    // SAFETY: loading libva runs only its (well-behaved) initialisers, and every
    // symbol is given the type of its declaration in va.h / va_drm.h.
    let va = VA.get_or_init(|| unsafe {
        let load = || -> Result<Va> {
            let va = Library::new("libva.so.2").context("libva.so.2 not found (install libva2 / libva)")?;
            let drm = Library::new("libva-drm.so.2").context("libva-drm.so.2 not found")?;
            Ok(Va {
                get_display_drm: sym(&drm, "vaGetDisplayDRM")?,
                initialize: sym(&va, "vaInitialize")?,
                terminate: sym(&va, "vaTerminate")?,
                error_str: sym(&va, "vaErrorStr")?,
                query_vendor_string: sym(&va, "vaQueryVendorString")?,
                max_num_entrypoints: sym(&va, "vaMaxNumEntrypoints")?,
                query_config_entrypoints: sym(&va, "vaQueryConfigEntrypoints")?,
                get_config_attributes: sym(&va, "vaGetConfigAttributes")?,
                create_config: sym(&va, "vaCreateConfig")?,
                destroy_config: sym(&va, "vaDestroyConfig")?,
                create_surfaces: sym(&va, "vaCreateSurfaces")?,
                destroy_surfaces: sym(&va, "vaDestroySurfaces")?,
                create_context: sym(&va, "vaCreateContext")?,
                destroy_context: sym(&va, "vaDestroyContext")?,
                create_buffer: sym(&va, "vaCreateBuffer")?,
                destroy_buffer: sym(&va, "vaDestroyBuffer")?,
                map_buffer: sym(&va, "vaMapBuffer")?,
                unmap_buffer: sym(&va, "vaUnmapBuffer")?,
                begin_picture: sym(&va, "vaBeginPicture")?,
                render_picture: sym(&va, "vaRenderPicture")?,
                end_picture: sym(&va, "vaEndPicture")?,
                sync_surface: sym(&va, "vaSyncSurface")?,
                derive_image: sym(&va, "vaDeriveImage")?,
                create_image: sym(&va, "vaCreateImage")?,
                destroy_image: sym(&va, "vaDestroyImage")?,
                put_image: sym(&va, "vaPutImage")?,
                sync_surface2: sym(&va, "vaSyncSurface2").ok(),
                set_error_callback: sym(&va, "vaSetErrorCallback").ok(),
                set_info_callback: sym(&va, "vaSetInfoCallback").ok(),
                _va: va,
                _drm: drm,
            })
        };
        load().map_err(|e| format!("{e:#}"))
    });
    va.as_ref().map_err(|e| anyhow!("{e}"))
}

/// libva's messages go to the log instead of stderr.
unsafe extern "C" fn on_message(_: *mut c_void, msg: *const c_char) {
    if !msg.is_null() {
        // SAFETY: libva passes a NUL-terminated string valid for this call.
        log::debug!("libva: {}", unsafe { CStr::from_ptr(msg) }.to_string_lossy().trim_end());
    }
}

/// The GPU render nodes to try, in order: `RD_VAAPI_DEVICE` if set, else every
/// `/dev/dri/renderD*`.
fn render_nodes() -> Vec<PathBuf> {
    if let Some(dev) = std::env::var_os("RD_VAAPI_DEVICE") {
        return vec![PathBuf::from(dev)];
    }
    let mut nodes: Vec<PathBuf> = std::fs::read_dir("/dev/dri")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("renderD")))
        .collect();
    nodes.sort();
    nodes
}

/// One initialised VA display on a render node.
struct Display {
    va: &'static Va,
    dpy: VADisplay,
    vendor: String,
    device: String,
    /// The render node stays open for as long as the display lives.
    _fd: File,
}

impl Display {
    fn open(va: &'static Va, node: &Path) -> Result<Display> {
        let fd = OpenOptions::new().read(true).write(true).open(node).with_context(|| format!("open {}", node.display()))?;
        // SAFETY: plain libva calls on a display we own; the fd outlives the display.
        unsafe {
            let dpy = (va.get_display_drm)(fd.as_raw_fd());
            if dpy.is_null() {
                bail!("{}: no VA display", node.display());
            }
            if let Some(f) = va.set_error_callback {
                f(dpy, Some(on_message), null_mut());
            }
            if let Some(f) = va.set_info_callback {
                f(dpy, Some(on_message), null_mut());
            }
            let (mut major, mut minor) = (0, 0);
            let st = (va.initialize)(dpy, &mut major, &mut minor);
            if st != VA_STATUS_SUCCESS {
                // vaTerminate also frees a display that failed to initialise.
                (va.terminate)(dpy);
                bail!("{}: vaInitialize: {}", node.display(), status_text(va, st));
            }
            let vendor = (va.query_vendor_string)(dpy);
            let vendor = if vendor.is_null() { "unknown driver".into() } else { short_vendor(&CStr::from_ptr(vendor).to_string_lossy()) };
            let device = node.file_name().map_or_else(|| node.display().to_string(), |n| n.to_string_lossy().into_owned());
            Ok(Display { va, dpy, vendor, device, _fd: fd })
        }
    }

    fn check(&self, st: VAStatus, what: &str) -> Result<()> {
        if st == VA_STATUS_SUCCESS {
            Ok(())
        } else {
            Err(anyhow!("{what}: {}", status_text(self.va, st)))
        }
    }

    /// The best H.264 encoder profile and entrypoint, if the driver has one.
    fn find_h264(&self) -> Option<(c_int, c_int)> {
        // SAFETY: the entrypoint array has room for the driver's maximum.
        unsafe {
            let max = (self.va.max_num_entrypoints)(self.dpy).max(16) as usize;
            let mut eps = vec![0 as c_int; max];
            // Constrained Baseline decodes everywhere; Main/High with CAVLC/CABAC are
            // fine for OpenH264 too and are all some GPUs offer.
            for profile in [PROFILE_H264_CONSTRAINED_BASELINE, PROFILE_H264_MAIN, PROFILE_H264_HIGH] {
                let mut n = 0;
                if (self.va.query_config_entrypoints)(self.dpy, profile, eps.as_mut_ptr(), &mut n) != VA_STATUS_SUCCESS {
                    continue;
                }
                let eps = &eps[..(n.max(0) as usize).min(max)];
                for ep in [ENTRYPOINT_ENC_SLICE, ENTRYPOINT_ENC_SLICE_LP] {
                    if eps.contains(&ep) {
                        return Some((profile, ep));
                    }
                }
            }
            None
        }
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        // SAFETY: the display was initialised by us and nothing uses it any more.
        unsafe {
            (self.va.terminate)(self.dpy);
        }
    }
}

fn status_text(va: &Va, st: VAStatus) -> String {
    // SAFETY: vaErrorStr returns a static string.
    let s = unsafe { (va.error_str)(st) };
    if s.is_null() {
        format!("VA error {st:#x}")
    } else {
        format!("{} ({st:#x})", unsafe { CStr::from_ptr(s) }.to_string_lossy())
    }
}

/// "Intel iHD driver for Intel(R) Gen Graphics - 24.1.0 ()" -> "Intel iHD driver for
/// Intel(R) Gen Graphics"; "Mesa Gallium driver 24.0.9 for AMD Radeon RX 6600 (radeonsi,
/// navi23, ...)" -> "Mesa Gallium driver 24.0.9 for AMD Radeon RX 6600".
fn short_vendor(s: &str) -> String {
    let s = s.split(" - ").next().unwrap_or(s);
    let s = s.split(" (").next().unwrap_or(s);
    s.trim().to_string()
}

/// Names of the VA-API H.264 encoders found (for `rd-host info`).
pub fn describe_hardware() -> Vec<String> {
    let nodes = render_nodes();
    if nodes.is_empty() {
        return Vec::new();
    }
    let Ok(va) = library() else { return Vec::new() };
    nodes
        .iter()
        .filter_map(|n| {
            let d = Display::open(va, n).ok()?;
            d.find_h264()?;
            Some(format!("VA-API {} ({})", d.vendor, d.device))
        })
        .collect()
}

/// The lowest H.264 level (Table A-1) that allows this picture size and rate.
fn level_idc(mbs: u32, fps: u32) -> u8 {
    let rate = mbs.saturating_mul(fps.max(1));
    // (level_idc, max macroblocks per frame, max macroblocks per second)
    for (level, frame, per_sec) in [(41, 8192, 245_760), (42, 8704, 522_240), (50, 22_080, 589_824), (51, 36_864, 983_040)] {
        if mbs <= frame && rate <= per_sec {
            return level;
        }
    }
    52
}

fn as_bytes<T>(v: &T) -> &[u8] {
    // SAFETY: reads the plain-data parameter structs above as bytes; they have no
    // padding that libva would care about.
    unsafe { std::slice::from_raw_parts((v as *const T).cast(), std::mem::size_of::<T>()) }
}

/// A misc parameter buffer: the type, then the parameter struct.
fn misc<T>(kind: u32, v: &T) -> Vec<u8> {
    let mut b = kind.to_ne_bytes().to_vec();
    b.extend_from_slice(as_bytes(v));
    b
}

/// # Safety
/// `T` must be one of the plain-data libva parameter structs above (all-zero is valid).
unsafe fn zeroed<T>() -> Box<T> {
    // Allocated zeroed in place (padding included, since it is sent to libva as
    // bytes), and boxed: the slice parameters alone are 3 KB.
    let layout = std::alloc::Layout::new::<T>();
    let p = std::alloc::alloc_zeroed(layout) as *mut T;
    if p.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    Box::from_raw(p)
}

/// Copy `rows` rows of `width` bytes into a mapped plane of `out_width` x `out_rows`
/// bytes, repeating the last row and the last `unit` bytes of each row into the
/// padding (macroblock alignment), so the padding costs no bits.
///
/// # Safety
/// `dst` must be valid for `pitch * out_rows` bytes, with `out_width <= pitch`.
unsafe fn copy_plane(dst: *mut u8, pitch: usize, src: &[u8], width: usize, rows: usize, out_width: usize, out_rows: usize, unit: usize) {
    let width = width.min(out_width);
    for row in 0..out_rows {
        let s = &src[row.min(rows - 1) * (src.len() / rows)..][..width];
        let d = std::slice::from_raw_parts_mut(dst.add(row * pitch), out_width);
        d[..width].copy_from_slice(s);
        let mut x = width;
        while x + unit <= out_width {
            d.copy_within(width - unit..width, x);
            x += unit;
        }
    }
}

pub struct VaapiEncoder {
    config: VAID,
    context: VAID,
    /// The upload surface, then the two reconstructed pictures (current / reference).
    surfaces: [VAID; 3],
    coded: VAID,
    /// Upload image, for drivers whose surfaces can't be mapped directly.
    image: Option<VAImage>,
    derive: bool,
    width: u32,
    height: u32,
    mb_w: u32,
    mb_h: u32,
    cabac: bool,
    bitrate: u32,
    fps: u32,
    /// Frames between keyframes the encoder inserts on its own (10 minutes).
    gop: u32,
    rc_changed: bool,
    force_idr: bool,
    /// Frames since the last IDR, and the reconstructed surface (index) to write next.
    since_idr: u32,
    cur: usize,
    idr_pic_id: u16,
    /// The SPS and PPS of the last keyframe that had them.
    headers: Vec<u8>,
    nv12: Vec<u8>,
    name: String,
    // Last: the display must outlive everything above (dropped after `drop` runs).
    d: Display,
}

// SAFETY: the VA display, its objects and the render node are used from one thread at a
// time (the encoder is owned by one viewer's pipeline); libva allows moving between
// threads.
unsafe impl Send for VaapiEncoder {}

impl VaapiEncoder {
    /// Open the first VA-API H.264 encoder that accepts this size. `width` and `height`
    /// must be even.
    pub fn new(width: u32, height: u32, bitrate: u32, fps: u32) -> Result<Self> {
        if width % 2 != 0 || height % 2 != 0 {
            bail!("odd picture size");
        }
        let nodes = render_nodes();
        if nodes.is_empty() {
            bail!("no GPU render node (/dev/dri/renderD*)");
        }
        let va = library()?;
        // RD_HW_ENCODER=amd (any part of the driver name) picks one GPU's encoder.
        let want = std::env::var("RD_HW_ENCODER").ok().map(|w| w.to_lowercase());
        let mut last = anyhow!("no VA-API H.264 encoder");
        for node in &nodes {
            let r = Display::open(va, node).and_then(|d| {
                if want.as_ref().is_some_and(|w| !d.vendor.to_lowercase().contains(w)) {
                    bail!("{} is not RD_HW_ENCODER", d.vendor);
                }
                Self::open(d, width, height, bitrate, fps)
            });
            match r {
                Ok(e) => return Ok(e),
                Err(e) => {
                    log::debug!("{}: {e:#}", node.display());
                    last = e.context(node.display().to_string());
                }
            }
        }
        Err(last)
    }

    fn open(d: Display, width: u32, height: u32, bitrate: u32, fps: u32) -> Result<Self> {
        let (profile, entrypoint) = d.find_h264().ok_or_else(|| anyhow!("{}: no H.264 encoder", d.vendor))?;
        let (va, dpy) = (d.va, d.dpy);
        let mut attrs = [VAConfigAttrib { kind: ATTRIB_RT_FORMAT, value: 0 }, VAConfigAttrib { kind: ATTRIB_RATE_CONTROL, value: 0 }];
        // SAFETY: the attribute array has the length passed.
        d.check(unsafe { (va.get_config_attributes)(dpy, profile, entrypoint, attrs.as_mut_ptr(), 2) }, "config attributes")?;
        if attrs[0].value == ATTRIB_NOT_SUPPORTED || attrs[0].value & RT_FORMAT_YUV420 == 0 {
            bail!("{}: no 4:2:0 encoding", d.vendor);
        }
        let rc = if attrs[1].value == ATTRIB_NOT_SUPPORTED { 0 } else { attrs[1].value };
        // Variable bitrate capped at the target: a still screen then costs almost
        // nothing, where CBR would fill every frame up to the full rate.
        let (rc_mode, rc_name) = if rc & RC_VBR != 0 {
            (RC_VBR, "VBR")
        } else if rc & RC_CBR != 0 {
            (RC_CBR, "CBR")
        } else {
            bail!("{}: no bitrate control", d.vendor);
        };
        let (mb_w, mb_h) = (width.div_ceil(16), height.div_ceil(16));
        let profile_name = match profile {
            PROFILE_H264_CONSTRAINED_BASELINE => "Constrained Baseline",
            PROFILE_H264_MAIN => "Main",
            _ => "High",
        };
        let mut e = VaapiEncoder {
            config: VA_INVALID_ID,
            context: VA_INVALID_ID,
            surfaces: [VA_INVALID_ID; 3],
            coded: VA_INVALID_ID,
            image: None,
            derive: true,
            width,
            height,
            mb_w,
            mb_h,
            // CABAC (smaller) wherever the profile allows it.
            cabac: profile != PROFILE_H264_CONSTRAINED_BASELINE,
            bitrate,
            fps: fps.max(1),
            gop: fps.max(1).saturating_mul(600),
            rc_changed: false,
            force_idr: true,
            since_idr: 0,
            cur: 0,
            idr_pic_id: 0,
            headers: Vec::new(),
            nv12: Vec::new(),
            name: format!("VA-API {}, {rc_name}", d.vendor),
            d,
        };
        // From here on, Drop releases whatever was created if a step fails.
        let (aw, ah) = (mb_w * 16, mb_h * 16);
        // SAFETY: libva calls on our display; every out-pointer is valid for the call.
        unsafe {
            let mut cfg = [VAConfigAttrib { kind: ATTRIB_RT_FORMAT, value: RT_FORMAT_YUV420 }, VAConfigAttrib { kind: ATTRIB_RATE_CONTROL, value: rc_mode }];
            e.d.check((va.create_config)(dpy, profile, entrypoint, cfg.as_mut_ptr(), 2, &mut e.config), "create config")?;
            e.d.check((va.create_surfaces)(dpy, RT_FORMAT_YUV420, aw, ah, e.surfaces.as_mut_ptr(), 3, null_mut(), 0), "create surfaces")?;
            e.d.check((va.create_context)(dpy, e.config, aw as c_int, ah as c_int, PROGRESSIVE, e.surfaces.as_mut_ptr(), 3, &mut e.context), "create context")?;
            // Room for an uncompressed picture: a keyframe never comes close.
            let size = aw * ah * 3 / 2 + 65_536;
            e.d.check((va.create_buffer)(dpy, e.context, BUFFER_CODED, size, 1, null_mut(), &mut e.coded), "create output buffer")?;
        }
        log::info!("hardware H.264 encoder: {} on {} ({width}x{height}, {profile_name})", e.name, e.d.device);
        Ok(e)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn set_bitrate(&mut self, bps: u32) {
        if bps != self.bitrate {
            self.bitrate = bps;
            // Sent with the next frame; the driver's rate control picks it up there.
            self.rc_changed = true;
        }
    }

    pub fn force_keyframe(&mut self) {
        self.force_idr = true;
    }

    /// Encode one `0x00RRGGBB` picture of exactly the encoder's (even) size.
    pub fn encode(&mut self, pixels: &[u32]) -> Result<H264Frame> {
        let (w, h) = (self.width as usize, self.height as usize);
        if pixels.len() != w * h {
            bail!("picture size does not match the encoder");
        }
        bgrx_to_nv12(pixels, w, h, &mut self.nv12);
        self.upload().context("upload")?;

        let idr = self.force_idr || self.since_idr >= self.gop;
        if idr {
            self.since_idr = 0;
        }
        let mut bufs: Vec<VAID> = Vec::with_capacity(6);
        let r = self.submit(idr, &mut bufs);
        for b in bufs {
            // SAFETY: buffers we created for this frame; the driver is done with them
            // after vaEndPicture.
            unsafe {
                (self.d.va.destroy_buffer)(self.d.dpy, b);
            }
        }
        r?;
        self.rc_changed = false;
        self.sync()?;
        let mut data = self.read_output()?;
        if data.is_empty() {
            bail!("{}: the encoder produced no data", self.name);
        }

        if idr {
            self.force_idr = false;
            self.idr_pic_id = self.idr_pic_id.wrapping_add(1);
            if has_nal(&data, 7) && has_nal(&data, 8) {
                self.headers = parameter_sets(&data);
            } else if self.headers.is_empty() {
                // Without them no client could decode the stream: let OpenH264 take over.
                bail!("{}: the driver writes no SPS/PPS", self.name);
            } else {
                let mut v = self.headers.clone();
                v.extend_from_slice(&data);
                data = v;
            }
        }
        self.since_idr += 1;
        self.cur ^= 1;
        Ok(H264Frame { width: self.width, height: self.height, keyframe: idr, data })
    }

    /// The reconstructed surface for frame `i` (0: being encoded, 1: its reference).
    fn recon(&self, i: usize) -> VAID {
        self.surfaces[1 + (self.cur ^ i)]
    }

    fn buffer(&self, kind: c_int, data: &[u8], bufs: &mut Vec<VAID>) -> Result<()> {
        let mut id = VA_INVALID_ID;
        // SAFETY: libva copies `data` into the new buffer.
        let st = unsafe { (self.d.va.create_buffer)(self.d.dpy, self.context, kind, data.len() as c_uint, 1, data.as_ptr() as *mut c_void, &mut id) };
        self.d.check(st, "create parameter buffer")?;
        bufs.push(id);
        Ok(())
    }

    /// Hand one picture to the encoder: parameters for the sequence (on keyframes), rate
    /// control (on keyframes and bitrate changes), the picture and its single slice.
    fn submit(&self, idr: bool, bufs: &mut Vec<VAID>) -> Result<()> {
        // POC type 2 (output order = decode order) with 16-bit frame_num and POC LSB;
        // the POC is also given as a type-0 LSB for drivers that write that instead.
        let frame_num = self.since_idr as u16;
        let poc = (self.since_idr as i32).wrapping_mul(2);
        let max_bits = self.bitrate;

        if idr {
            // SAFETY: plain-data struct; all-zero is a valid starting point.
            let mut s = unsafe { zeroed::<VAEncSequenceParameterBufferH264>() };
            s.level_idc = level_idc(self.mb_w * self.mb_h, self.fps);
            s.intra_period = self.gop;
            s.intra_idr_period = self.gop;
            s.ip_period = 1;
            s.bits_per_second = max_bits;
            s.max_num_ref_frames = 1;
            s.picture_width_in_mbs = self.mb_w as u16;
            s.picture_height_in_mbs = self.mb_h as u16;
            s.seq_fields = 1 // chroma_format_idc: 4:2:0
                | 1 << 2 // frame_mbs_only
                | 1 << 5 // direct_8x8_inference
                | 12 << 6 // log2_max_frame_num_minus4
                | 2 << 10 // pic_order_cnt_type
                | 12 << 12; // log2_max_pic_order_cnt_lsb_minus4
            let (crop_x, crop_y) = (self.mb_w * 16 - self.width, self.mb_h * 16 - self.height);
            if crop_x != 0 || crop_y != 0 {
                s.frame_cropping_flag = 1;
                // In chroma samples (2 pixels for 4:2:0).
                s.frame_crop_right_offset = crop_x / 2;
                s.frame_crop_bottom_offset = crop_y / 2;
            }
            // Timing and "no reordering" information, so decoders show each picture
            // as soon as it arrives.
            s.vui_parameters_present_flag = 1;
            s.vui_fields = 1 << 1 // timing_info_present
                | 1 << 2 // bitstream_restriction
                | 15 << 3 // log2_max_mv_length_horizontal
                | 15 << 8 // log2_max_mv_length_vertical
                | 1 << 15; // motion_vectors_over_pic_boundaries
            s.num_units_in_tick = 1;
            s.time_scale = 2 * self.fps;
            self.buffer(BUFFER_SEQUENCE, as_bytes(&*s), bufs)?;
        }

        if idr || self.rc_changed {
            let rc = VAEncMiscParameterRateControl {
                bits_per_second: max_bits,
                target_percentage: 100,
                window_size: 500,
                min_qp: 10,
                // reset (only for a change mid-stream), disable_frame_skip,
                // disable_bit_stuffing.
                rc_flags: (!idr && self.rc_changed) as u32 | 1 << 1 | 1 << 2,
                ..Default::default()
            };
            self.buffer(BUFFER_MISC, &misc(MISC_RATE_CONTROL, &rc), bufs)?;
            let fr = VAEncMiscParameterFrameRate { framerate: self.fps, ..Default::default() };
            self.buffer(BUFFER_MISC, &misc(MISC_FRAME_RATE, &fr), bufs)?;
            // Half a second of buffer: a keyframe can't hold up the link for long.
            let hrd = VAEncMiscParameterHRD { buffer_size: max_bits / 2, initial_buffer_fullness: max_bits / 2 * 3 / 4, ..Default::default() };
            self.buffer(BUFFER_MISC, &misc(MISC_HRD, &hrd), bufs)?;
        }

        let curr = VAPictureH264 {
            picture_id: self.recon(0),
            frame_idx: frame_num as u32,
            flags: 0,
            top_field_order_cnt: poc,
            bottom_field_order_cnt: poc,
            va_reserved: [0; 4],
        };
        let reference = (!idr).then(|| VAPictureH264 {
            picture_id: self.recon(1),
            frame_idx: frame_num.wrapping_sub(1) as u32,
            flags: PICTURE_H264_SHORT_TERM_REFERENCE,
            top_field_order_cnt: poc - 2,
            bottom_field_order_cnt: poc - 2,
            va_reserved: [0; 4],
        });

        // SAFETY: plain-data struct; all-zero is a valid starting point.
        let mut p = unsafe { zeroed::<VAEncPictureParameterBufferH264>() };
        p.curr_pic = curr;
        p.reference_frames = [VAPictureH264::INVALID; 16];
        if let Some(r) = reference {
            p.reference_frames[0] = r;
        }
        p.coded_buf = self.coded;
        p.frame_num = frame_num;
        p.pic_init_qp = 26;
        p.pic_fields = idr as u32 // idr_pic
            | 1 << 1 // reference_pic: every picture is the next one's reference
            | (self.cabac as u32) << 3 // entropy_coding_mode
            | 1 << 9; // deblocking_filter_control_present
        self.buffer(BUFFER_PICTURE, as_bytes(&*p), bufs)?;

        // SAFETY: as above.
        let mut sl = unsafe { zeroed::<VAEncSliceParameterBufferH264>() };
        sl.num_macroblocks = self.mb_w * self.mb_h;
        sl.macroblock_info = VA_INVALID_ID;
        sl.slice_type = if idr { SLICE_I } else { SLICE_P };
        sl.idr_pic_id = self.idr_pic_id;
        sl.pic_order_cnt_lsb = poc as u16;
        sl.ref_pic_list0 = [VAPictureH264::INVALID; 32];
        sl.ref_pic_list1 = [VAPictureH264::INVALID; 32];
        if let Some(r) = reference {
            sl.ref_pic_list0[0] = r;
        }
        self.buffer(BUFFER_SLICE, as_bytes(&*sl), bufs)?;

        let (va, dpy) = (self.d.va, self.d.dpy);
        // SAFETY: libva calls on our context; `bufs` holds `bufs.len()` buffer ids.
        unsafe {
            self.d.check((va.begin_picture)(dpy, self.context, self.surfaces[0]), "vaBeginPicture")?;
            let st = (va.render_picture)(dpy, self.context, bufs.as_mut_ptr(), bufs.len() as c_int);
            // vaEndPicture also after a failed render, to leave the context usable.
            let end = (va.end_picture)(dpy, self.context);
            self.d.check(st, "vaRenderPicture")?;
            self.d.check(end, "vaEndPicture")
        }
    }

    /// Wait for the picture to be encoded (bounded where libva allows it).
    fn sync(&self) -> Result<()> {
        let (va, dpy) = (self.d.va, self.d.dpy);
        // SAFETY: plain libva calls on our surface.
        let st = unsafe {
            match va.sync_surface2 {
                Some(f) => match f(dpy, self.surfaces[0], 1_000_000_000) {
                    VA_STATUS_ERROR_UNIMPLEMENTED => (va.sync_surface)(dpy, self.surfaces[0]),
                    st => st,
                },
                None => (va.sync_surface)(dpy, self.surfaces[0]),
            }
        };
        self.d.check(st, "waiting for the encoder")
    }

    /// Collect the coded picture (a list of segments) from the output buffer.
    fn read_output(&self) -> Result<Vec<u8>> {
        let (va, dpy) = (self.d.va, self.d.dpy);
        let mut out = Vec::new();
        let mut overflow = false;
        // SAFETY: the mapped segment list and its data stay valid until vaUnmapBuffer.
        unsafe {
            let mut p: *mut c_void = null_mut();
            self.d.check((va.map_buffer)(dpy, self.coded, &mut p), "map output")?;
            let mut seg = p as *const VACodedBufferSegment;
            while let Some(s) = NonNull::new(seg as *mut VACodedBufferSegment) {
                let s = s.as_ref();
                overflow |= s.status & CODED_SLICE_OVERFLOW != 0;
                if !s.buf.is_null() && s.size > 0 {
                    out.extend_from_slice(std::slice::from_raw_parts(s.buf as *const u8, s.size as usize));
                }
                seg = s.next;
            }
            (va.unmap_buffer)(dpy, self.coded);
        }
        if overflow {
            bail!("{}: output buffer overflow", self.name);
        }
        Ok(out)
    }

    /// Put the NV12 picture into the upload surface: mapped directly where the driver
    /// allows it, else through an image and vaPutImage.
    fn upload(&mut self) -> Result<()> {
        let (va, dpy) = (self.d.va, self.d.dpy);
        let (aw, ah) = (self.mb_w * 16, self.mb_h * 16);
        if self.derive {
            let mut img = VAImage::default();
            // SAFETY: libva fills `img`; we destroy the derived image afterwards.
            if unsafe { (va.derive_image)(dpy, self.surfaces[0], &mut img) } == VA_STATUS_SUCCESS {
                let r = if img.format.fourcc == FOURCC_NV12 { self.write_image(&img) } else { Err(anyhow!("surface is not NV12")) };
                unsafe {
                    (va.destroy_image)(dpy, img.image_id);
                }
                match r {
                    Ok(()) => return Ok(()),
                    Err(e) => log::debug!("{}: direct upload failed ({e:#}); using vaPutImage", self.name),
                }
            }
            self.derive = false;
        }
        let img = match self.image {
            Some(img) => img,
            None => {
                let mut fmt = VAImageFormat { fourcc: FOURCC_NV12, byte_order: LSB_FIRST, bits_per_pixel: 12, ..Default::default() };
                let mut img = VAImage::default();
                // SAFETY: libva fills `img`; Drop destroys it.
                self.d.check(unsafe { (va.create_image)(dpy, &mut fmt, aw as c_int, ah as c_int, &mut img) }, "create NV12 image")?;
                self.image = Some(img);
                img
            }
        };
        self.write_image(&img)?;
        // SAFETY: copies our image into our surface.
        let st = unsafe { (va.put_image)(dpy, self.surfaces[0], img.image_id, 0, 0, aw, ah, 0, 0, aw, ah) };
        self.d.check(st, "vaPutImage")
    }

    fn write_image(&self, img: &VAImage) -> Result<()> {
        let (w, h) = (self.width as usize, self.height as usize);
        let (iw, ih) = ((img.width as usize).min(self.mb_w as usize * 16), (img.height as usize).min(self.mb_h as usize * 16));
        let (p0, p1) = (img.pitches[0] as usize, img.pitches[1] as usize);
        let (o0, o1) = (img.offsets[0] as usize, img.offsets[1] as usize);
        if img.num_planes < 2 || iw < w || ih < h || p0 < iw || p1 < iw || o0 + p0 * ih > img.data_size as usize || o1 + p1 * (ih / 2) > img.data_size as usize {
            bail!("unexpected NV12 image layout");
        }
        let (va, dpy) = (self.d.va, self.d.dpy);
        let (y, uv) = self.nv12.split_at(w * h);
        // SAFETY: the bounds were checked against the image's data size above; the
        // mapping lives until vaUnmapBuffer.
        unsafe {
            let mut p: *mut c_void = null_mut();
            self.d.check((va.map_buffer)(dpy, img.buf, &mut p), "map image")?;
            let base = p as *mut u8;
            copy_plane(base.add(o0), p0, y, w, h, iw, ih, 1);
            copy_plane(base.add(o1), p1, uv, w, h / 2, iw, ih / 2, 2);
            (va.unmap_buffer)(dpy, img.buf);
        }
        Ok(())
    }
}

impl Drop for VaapiEncoder {
    fn drop(&mut self) {
        let (va, dpy) = (self.d.va, self.d.dpy);
        // SAFETY: releases only the objects this encoder created; the display is
        // terminated afterwards (when the `d` field drops).
        unsafe {
            if self.coded != VA_INVALID_ID {
                (va.destroy_buffer)(dpy, self.coded);
            }
            if let Some(img) = self.image {
                (va.destroy_image)(dpy, img.image_id);
            }
            if self.context != VA_INVALID_ID {
                (va.destroy_context)(dpy, self.context);
            }
            if self.surfaces[0] != VA_INVALID_ID {
                (va.destroy_surfaces)(dpy, self.surfaces.as_mut_ptr(), 3);
            }
            if self.config != VA_INVALID_ID {
                (va.destroy_config)(dpy, self.config);
            }
        }
    }
}

impl HwEncoder for VaapiEncoder {
    fn name(&self) -> &str {
        VaapiEncoder::name(self)
    }
    fn size(&self) -> (u32, u32) {
        VaapiEncoder::size(self)
    }
    fn set_bitrate(&mut self, bps: u32) {
        VaapiEncoder::set_bitrate(self, bps)
    }
    fn force_keyframe(&mut self) {
        VaapiEncoder::force_keyframe(self)
    }
    fn encode(&mut self, pixels: &[u32]) -> Result<H264Frame> {
        VaapiEncoder::encode(self, pixels)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    /// The declarations above against libva 2.20's headers (x86_64 / aarch64).
    #[test]
    fn layout() {
        assert_eq!(size_of::<VAPictureH264>(), 36);
        assert_eq!(size_of::<VAConfigAttrib>(), 8);
        assert_eq!(size_of::<VAImageFormat>(), 48);
        assert_eq!(size_of::<VAEncMiscParameterRateControl>(), 60);
        assert_eq!(size_of::<VAEncMiscParameterFrameRate>(), 24);
        assert_eq!(size_of::<VAEncMiscParameterHRD>(), 24);
        assert_eq!(size_of::<VAEncSequenceParameterBufferH264>(), 1132);
        assert_eq!(size_of::<VAEncPictureParameterBufferH264>(), 648);
        assert_eq!(size_of::<VAEncSliceParameterBufferH264>(), 3140);
        assert_eq!(offset_of!(VAEncSequenceParameterBufferH264, seq_fields), 28);
        assert_eq!(offset_of!(VAEncSequenceParameterBufferH264, bit_depth_luma_minus8), 32);
        assert_eq!(offset_of!(VAEncSequenceParameterBufferH264, frame_cropping_flag), 1068);
        assert_eq!(offset_of!(VAEncSequenceParameterBufferH264, vui_fields), 1092);
        assert_eq!(offset_of!(VAEncSequenceParameterBufferH264, time_scale), 1112);
        assert_eq!(offset_of!(VAEncPictureParameterBufferH264, coded_buf), 612);
        assert_eq!(offset_of!(VAEncPictureParameterBufferH264, frame_num), 620);
        assert_eq!(offset_of!(VAEncPictureParameterBufferH264, pic_fields), 628);
        assert_eq!(offset_of!(VAEncSliceParameterBufferH264, ref_pic_list0), 36);
        assert_eq!(offset_of!(VAEncSliceParameterBufferH264, luma_weight_l0), 2344);
        assert_eq!(offset_of!(VAEncSliceParameterBufferH264, chroma_weight_l0), 2474);
        assert_eq!(offset_of!(VAEncSliceParameterBufferH264, cabac_init_idc), 3118);
        assert_eq!(offset_of!(VAEncMiscParameterRateControl, rc_flags), 24);
        assert_eq!(offset_of!(VAEncMiscParameterRateControl, max_qp), 32);
        if size_of::<usize>() == 8 {
            assert_eq!(size_of::<VAImage>(), 120);
            assert_eq!(offset_of!(VAImage, buf), 52);
            assert_eq!(offset_of!(VAImage, width), 56);
            assert_eq!(offset_of!(VAImage, num_planes), 64);
            assert_eq!(offset_of!(VAImage, pitches), 68);
            assert_eq!(offset_of!(VAImage, offsets), 80);
            assert_eq!(size_of::<VACodedBufferSegment>(), 48);
            assert_eq!(offset_of!(VACodedBufferSegment, status), 8);
            assert_eq!(offset_of!(VACodedBufferSegment, buf), 16);
            assert_eq!(offset_of!(VACodedBufferSegment, next), 24);
        }
    }

    #[test]
    fn levels_and_vendor_names() {
        assert_eq!(level_idc(120 * 68, 30), 41); // 1080p30
        assert_eq!(level_idc(120 * 68, 60), 42); // 1080p60
        assert_eq!(level_idc(160 * 90, 30), 50); // 1440p30
        assert_eq!(level_idc(240 * 135, 30), 51); // 2160p30
        assert_eq!(level_idc(240 * 135, 60), 52);
        assert_eq!(short_vendor("Intel iHD driver for Intel(R) Gen Graphics - 24.1.0 ()"), "Intel iHD driver for Intel(R) Gen Graphics");
        assert_eq!(short_vendor("Mesa Gallium driver 24.0.9 for AMD Radeon RX 6600 (radeonsi, navi23, LLVM 17)"), "Mesa Gallium driver 24.0.9 for AMD Radeon RX 6600");
    }

    #[test]
    fn padding_repeats_edges() {
        // 3x2 luma into a 4x3 plane with pitch 5.
        let mut out = [0u8; 15];
        unsafe { copy_plane(out.as_mut_ptr(), 5, &[1, 2, 3, 4, 5, 6], 3, 2, 4, 3, 1) };
        assert_eq!(out, [1, 2, 3, 3, 0, 4, 5, 6, 6, 0, 4, 5, 6, 6, 0]);
        // One UV row of 2 pairs into 3 pairs.
        let mut out = [0u8; 6];
        unsafe { copy_plane(out.as_mut_ptr(), 6, &[1, 2, 3, 4], 4, 1, 6, 1, 2) };
        assert_eq!(out, [1, 2, 3, 4, 3, 4]);
    }

    /// `cargo test -p rd-core --features h264 --release vaapi_speed -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn vaapi_speed() {
        let (w, h) = (1920usize, 1080usize);
        let mut hw = VaapiEncoder::new(w as u32, h as u32, 8_000_000, 30).unwrap();
        let mut px: Vec<u32> = (0..w * h).map(|i| (i % w) as u32 * 0x010101 / 8).collect();
        let (mut t, mut bytes) = (std::time::Duration::ZERO, 0);
        for f in 0..90usize {
            for y in 200..500 {
                for x in 0..300 {
                    px[y * w + (x + f * 20) % w] = 0x00FF8800 ^ f as u32;
                }
            }
            let start = std::time::Instant::now();
            bytes += hw.encode(&px).unwrap().data.len();
            t += start.elapsed();
        }
        println!("{}: {:.1} ms/frame, {} KB", hw.name(), t.as_secs_f64() * 1000.0 / 90.0, bytes / 1024);
    }
}

//! Lossless local file metadata scrubber for outgoing uploads.
//!
//! Strips identifying EXIF/GPS/XMP/comment/user-data metadata from JPEG, PNG, WebP, and MP4/MOV
//! buffers without re-encoding pixels or video frames.

/// Detected media format for metadata scrubbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaFormat {
    Jpeg,
    Png,
    WebP,
    Mp4Mov,
    Unknown,
}

/// Output of scrubbing a media buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubResult {
    pub format: MediaFormat,
    pub bytes: Vec<u8>,
    pub stripped_segments: usize,
}

impl ScrubResult {
    pub fn was_modified(&self) -> bool {
        self.stripped_segments > 0
    }
}

/// Detects media format from magic bytes.
pub fn detect_format(data: &[u8]) -> MediaFormat {
    if data.len() >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
        return MediaFormat::Jpeg;
    }
    if data.len() >= 8 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        return MediaFormat::Png;
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return MediaFormat::WebP;
    }
    if data.len() >= 8
        && (&data[4..8] == b"ftyp" || &data[4..8] == b"moov" || &data[4..8] == b"free")
    {
        return MediaFormat::Mp4Mov;
    }
    MediaFormat::Unknown
}

/// Automatically detects the media format and strips metadata segments without re-encoding.
/// Unknown or malformed inputs are returned unchanged with `stripped_segments == 0`.
pub fn scrub_bytes(data: &[u8]) -> ScrubResult {
    let format = detect_format(data);
    match format {
        MediaFormat::Jpeg => scrub_jpeg(data),
        MediaFormat::Png => scrub_png(data),
        MediaFormat::WebP => scrub_webp(data),
        MediaFormat::Mp4Mov => scrub_mp4(data),
        MediaFormat::Unknown => ScrubResult {
            format,
            bytes: data.to_vec(),
            stripped_segments: 0,
        },
    }
}

/// Strips APP1 (EXIF/XMP/GPS), APP2 (ICC/FlashPix), APP12-APP14 (IPTC/Adobe), and COM segments
/// from a JPEG stream while preserving SOI, APP0 (JFIF), tables, frame headers, and scan data.
pub fn scrub_jpeg(data: &[u8]) -> ScrubResult {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return ScrubResult {
            format: MediaFormat::Jpeg,
            bytes: data.to_vec(),
            stripped_segments: 0,
        };
    }

    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&data[0..2]); // SOI
    let mut i = 2;
    let mut stripped = 0usize;

    while i < data.len() {
        if data[i] != 0xFF {
            // Unexpected raw bytes: append remainder untouched to avoid corrupting stream.
            out.extend_from_slice(&data[i..]);
            break;
        }
        // Skip fill 0xFF bytes
        let marker_start = i;
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            out.extend_from_slice(&data[marker_start..]);
            break;
        }
        let marker = data[i];
        i += 1;

        // EOI (0xD9) or standalone RSTn (0xD0..=0xD7) or TEM (0x01)
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }
        // SOS (0xDA): everything from SOS through EOI is entropy-coded image data.
        if marker == 0xDA {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&data[i..]);
            break;
        }

        if i + 2 > data.len() {
            out.extend_from_slice(&data[marker_start..]);
            break;
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            out.extend_from_slice(&data[marker_start..]);
            break;
        }

        let is_metadata_marker = matches!(marker, 0xE1 | 0xE2 | 0xEC | 0xED | 0xEE | 0xFE);
        if is_metadata_marker {
            stripped += 1;
        } else {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&data[i..i + seg_len]);
        }
        i += seg_len;
    }

    ScrubResult {
        format: MediaFormat::Jpeg,
        bytes: out,
        stripped_segments: stripped,
    }
}

/// Strips `eXIf`, `tEXt`, `zTXt`, `iTXt`, and `tIME` chunks from a PNG file.
pub fn scrub_png(data: &[u8]) -> ScrubResult {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if data.len() < 8 || &data[0..8] != SIG {
        return ScrubResult {
            format: MediaFormat::Png,
            bytes: data.to_vec(),
            stripped_segments: 0,
        };
    }

    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(SIG);
    let mut i = 8;
    let mut stripped = 0usize;

    while i + 12 <= data.len() {
        let chunk_len =
            u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
        let chunk_type = &data[i + 4..i + 8];
        let total = 12usize.saturating_add(chunk_len);
        if i + total > data.len() {
            out.extend_from_slice(&data[i..]);
            break;
        }
        let strip = matches!(chunk_type, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME");
        if strip {
            stripped += 1;
        } else {
            out.extend_from_slice(&data[i..i + total]);
        }
        i += total;
    }

    ScrubResult {
        format: MediaFormat::Png,
        bytes: out,
        stripped_segments: stripped,
    }
}

/// Strips `EXIF` and `XMP ` chunks from a WebP RIFF container and updates RIFF size + VP8X flags.
pub fn scrub_webp(data: &[u8]) -> ScrubResult {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return ScrubResult {
            format: MediaFormat::WebP,
            bytes: data.to_vec(),
            stripped_segments: 0,
        };
    }

    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&[0u8; 4]); // placeholder for RIFF size
    out.extend_from_slice(b"WEBP");

    let mut i = 12;
    let mut stripped = 0usize;

    while i + 8 <= data.len() {
        let fourcc = &data[i..i + 4];
        let chunk_size =
            u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]) as usize;
        let padded = chunk_size + (chunk_size & 1);
        let total = 8usize.saturating_add(padded);
        if i + total > data.len() {
            out.extend_from_slice(&data[i..]);
            break;
        }
        if fourcc == b"EXIF" || fourcc == b"XMP " {
            stripped += 1;
        } else if fourcc == b"VP8X" && chunk_size >= 1 {
            out.extend_from_slice(&data[i..i + 8]);
            let mut flags = data[i + 8];
            // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) feature flags.
            flags &= !(0x08 | 0x04);
            out.push(flags);
            out.extend_from_slice(&data[i + 9..i + total]);
        } else {
            out.extend_from_slice(&data[i..i + total]);
        }
        i += total;
    }

    let riff_size = (out.len().saturating_sub(8)) as u32;
    out[4..8].copy_from_slice(&riff_size.to_le_bytes());

    ScrubResult {
        format: MediaFormat::WebP,
        bytes: out,
        stripped_segments: stripped,
    }
}

/// Recursively strips `udta` and `meta` ISO-BMFF boxes from MP4/MOV containers, updating parent
/// box sizes accurately.
pub fn scrub_mp4(data: &[u8]) -> ScrubResult {
    let mut stripped = 0usize;
    let bytes = scrub_mp4_slice(data, &mut stripped);
    ScrubResult {
        format: MediaFormat::Mp4Mov,
        bytes,
        stripped_segments: stripped,
    }
}

fn is_mp4_container_box(box_type: &[u8]) -> bool {
    matches!(box_type, b"moov" | b"trak" | b"mdia" | b"minf" | b"edts")
}

fn is_mp4_metadata_box(box_type: &[u8]) -> bool {
    matches!(box_type, b"udta" | b"meta")
}

fn scrub_mp4_slice(data: &[u8], stripped: &mut usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;

    while i + 8 <= data.len() {
        let size32 = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let box_type = &data[i + 4..i + 8];
        let (header_len, box_len) = if size32 == 0 {
            (8usize, data.len() - i)
        } else if size32 == 1 {
            if i + 16 > data.len() {
                out.extend_from_slice(&data[i..]);
                break;
            }
            let size64 = u64::from_be_bytes([
                data[i + 8],
                data[i + 9],
                data[i + 10],
                data[i + 11],
                data[i + 12],
                data[i + 13],
                data[i + 14],
                data[i + 15],
            ]) as usize;
            (16usize, size64)
        } else {
            (8usize, size32 as usize)
        };

        if box_len < header_len || i + box_len > data.len() {
            out.extend_from_slice(&data[i..]);
            break;
        }

        if is_mp4_metadata_box(box_type) {
            *stripped += 1;
        } else if is_mp4_container_box(box_type) && header_len == 8 {
            let inner = scrub_mp4_slice(&data[i + 8..i + box_len], stripped);
            let new_size = (8 + inner.len()) as u32;
            out.extend_from_slice(&new_size.to_be_bytes());
            out.extend_from_slice(box_type);
            out.extend_from_slice(&inner);
        } else {
            out.extend_from_slice(&data[i..i + box_len]);
        }
        i += box_len;
    }

    if i < data.len() {
        out.extend_from_slice(&data[i..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn png_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out.extend_from_slice(&[0u8; 4]); // synthetic CRC for container test
        out
    }

    fn mp4_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn scrubs_jpeg_exif_gps_and_comment_while_keeping_image_data() {
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        // APP0 JFIF (kept)
        let app0 = b"JFIF\0\x01\x01";
        jpeg.extend_from_slice(&[0xFF, 0xE0]);
        jpeg.extend_from_slice(&((app0.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(app0);
        // APP1 EXIF with GPS + Camera (stripped)
        let exif = b"Exif\0\0Canon EOS R5 GPS 48.2082N 16.3738E";
        jpeg.extend_from_slice(&[0xFF, 0xE1]);
        jpeg.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(exif);
        // COM comment (stripped)
        let com = b"Secret author comment";
        jpeg.extend_from_slice(&[0xFF, 0xFE]);
        jpeg.extend_from_slice(&((com.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(com);
        // SOS + image scan + EOI (kept)
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0xFF, 0xD9]);

        let res = scrub_bytes(&jpeg);
        assert_eq!(res.format, MediaFormat::Jpeg);
        assert_eq!(res.stripped_segments, 2);
        assert!(res.bytes.starts_with(&[0xFF, 0xD8]));
        assert!(res.bytes.ends_with(&[0xFF, 0xD9]));
        assert!(contains_subslice(&res.bytes, b"JFIF"));
        assert!(!contains_subslice(&res.bytes, b"Canon EOS R5"));
        assert!(!contains_subslice(&res.bytes, b"48.2082N"));
        assert!(!contains_subslice(&res.bytes, b"Secret author"));
    }

    #[test]
    fn scrubs_png_exif_and_text_chunks_while_keeping_ihdr_idat_iend() {
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&png_chunk(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        png.extend_from_slice(&png_chunk(b"eXIf", b"GPS 48.2082N iPhone 16 Pro"));
        png.extend_from_slice(&png_chunk(b"tEXt", b"Author\0Alice"));
        png.extend_from_slice(&png_chunk(b"iTXt", b"Comment\0private location"));
        png.extend_from_slice(&png_chunk(b"IDAT", &[0x78, 0x9C, 0x63, 0x00, 0x00]));
        png.extend_from_slice(&png_chunk(b"IEND", &[]));

        let res = scrub_bytes(&png);
        assert_eq!(res.format, MediaFormat::Png);
        assert_eq!(res.stripped_segments, 3);
        assert!(res.bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(contains_subslice(&res.bytes, b"IHDR"));
        assert!(contains_subslice(&res.bytes, b"IDAT"));
        assert!(contains_subslice(&res.bytes, b"IEND"));
        assert!(!contains_subslice(&res.bytes, b"iPhone 16 Pro"));
        assert!(!contains_subslice(&res.bytes, b"Alice"));
        assert!(!contains_subslice(&res.bytes, b"private location"));
    }

    #[test]
    fn scrubs_webp_exif_and_xmp_and_updates_riff_header() {
        let mut chunks = Vec::new();
        // VP8X with EXIF (0x08) + XMP (0x04) + Alpha (0x10)
        chunks.extend_from_slice(b"VP8X");
        chunks.extend_from_slice(&10u32.to_le_bytes());
        chunks.extend_from_slice(&[0x1C, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // VP8 image payload (kept)
        let vp8 = b"PIXELDATA!";
        chunks.extend_from_slice(b"VP8 ");
        chunks.extend_from_slice(&(vp8.len() as u32).to_le_bytes());
        chunks.extend_from_slice(vp8);
        // EXIF chunk (stripped)
        let exif = b"Nikon Z8 GPS";
        chunks.extend_from_slice(b"EXIF");
        chunks.extend_from_slice(&(exif.len() as u32).to_le_bytes());
        chunks.extend_from_slice(exif);
        // XMP chunk (stripped, odd length with pad byte)
        let xmp = b"<xmp>GPS</xmp>!";
        chunks.extend_from_slice(b"XMP ");
        chunks.extend_from_slice(&(xmp.len() as u32).to_le_bytes());
        chunks.extend_from_slice(xmp);
        chunks.push(0); // pad

        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        webp.extend_from_slice(b"WEBP");
        webp.extend_from_slice(&chunks);

        let res = scrub_bytes(&webp);
        assert_eq!(res.format, MediaFormat::WebP);
        assert_eq!(res.stripped_segments, 2);
        assert_eq!(&res.bytes[0..4], b"RIFF");
        assert_eq!(&res.bytes[8..12], b"WEBP");
        let new_riff_size =
            u32::from_le_bytes([res.bytes[4], res.bytes[5], res.bytes[6], res.bytes[7]]) as usize;
        assert_eq!(new_riff_size, res.bytes.len() - 8);
        // VP8X flags cleared EXIF & XMP, kept Alpha (0x10)
        assert_eq!(res.bytes[20], 0x10);
        assert!(contains_subslice(&res.bytes, b"PIXELDATA!"));
        assert!(!contains_subslice(&res.bytes, b"Nikon Z8"));
        assert!(!contains_subslice(&res.bytes, b"<xmp>"));
    }

    #[test]
    fn scrubs_mp4_udta_and_meta_recursively_and_fixes_moov_size() {
        let ftyp = mp4_box(b"ftyp", b"isom\0\0\x02\0isomiso2");
        let mvhd = mp4_box(b"mvhd", b"header-bytes");
        let udta = mp4_box(b"udta", b"GPS +48.2082+016.3738/ Apple QuickTime");
        let meta = mp4_box(b"meta", b"com.apple.quicktime.location.ISO6709");
        let mut moov_inner = Vec::new();
        moov_inner.extend_from_slice(&mvhd);
        moov_inner.extend_from_slice(&udta);
        moov_inner.extend_from_slice(&meta);
        let moov = mp4_box(b"moov", &moov_inner);
        let mdat = mp4_box(b"mdat", b"video-frame-payload");

        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&ftyp);
        mp4.extend_from_slice(&moov);
        mp4.extend_from_slice(&mdat);

        let res = scrub_bytes(&mp4);
        assert_eq!(res.format, MediaFormat::Mp4Mov);
        assert_eq!(res.stripped_segments, 2);
        assert!(contains_subslice(&res.bytes, b"ftyp"));
        assert!(contains_subslice(&res.bytes, b"mvhd"));
        assert!(contains_subslice(&res.bytes, b"video-frame-payload"));
        assert!(!contains_subslice(&res.bytes, b"Apple QuickTime"));
        assert!(!contains_subslice(&res.bytes, b"location.ISO6709"));

        // Verify moov box size was updated to match 8 + mvhd.len()
        let moov_offset = ftyp.len();
        let moov_size = u32::from_be_bytes([
            res.bytes[moov_offset],
            res.bytes[moov_offset + 1],
            res.bytes[moov_offset + 2],
            res.bytes[moov_offset + 3],
        ]) as usize;
        assert_eq!(moov_size, 8 + mvhd.len());
    }
}

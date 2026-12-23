//! Read the Info.plist that build.rs links into `vulpine-reach`'s `__TEXT,__info_plist` section.
//!
//! macOS 15+ Local Network privacy tracks a program by its code signature and main-executable UUID, and shows the
//! `NSLocalNetworkUsageDescription` of the responsible code in its alert (TN3179). The helper is a standalone binary
//! run as a launchd agent, so that string lives in an Info.plist embedded in the executable. This module finds the
//! section in a Mach-O image (thin 64-bit, or the first slice of a universal file) and pulls string values out of the
//! XML plist, so `vulpine-reach lan-probe` can say what the running binary carries and a test can prove the link step
//! put it there. Pure byte parsing: no file I/O, no unsafe, no dependency.

/// The identifier the plist names and the signature should carry (`codesign --identifier`).
pub const IDENTIFIER: &str = "com.voidfab.vulpine.reach";
/// The key whose value the Local Network alert shows.
pub const USAGE_KEY: &str = "NSLocalNetworkUsageDescription";

const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const MACH_HEADER_64: usize = 32;
const SEGMENT_COMMAND_64: usize = 72;
const SECTION_64: usize = 80;

/// What a Mach-O image says about the parts Local Network privacy reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Embedded {
    /// The `__TEXT,__info_plist` bytes, when the section exists.
    pub plist: Option<Vec<u8>>,
    /// True when the image has an `LC_UUID` load command (TN3179: no UUID, odd behavior).
    pub has_uuid: bool,
}

impl Embedded {
    /// The plist's `<string>` value for `key`, when the section exists and holds one.
    pub fn value(&self, key: &str) -> Option<String> {
        self.plist.as_deref().and_then(|p| plist_string(p, key))
    }
}

fn u32_at(bytes: &[u8], at: usize, big: bool) -> Option<u32> {
    let b: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    })
}

fn u64_le(bytes: &[u8], at: usize) -> Option<u64> {
    let b: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn name16(bytes: &[u8], at: usize) -> Option<&[u8]> {
    let raw = bytes.get(at..at.checked_add(16)?)?;
    Some(raw.split(|b| *b == 0).next().unwrap_or(raw))
}

/// Parse a Mach-O image: a thin little-endian 64-bit file, or a universal file (its first slice). `None` when the
/// bytes are not one of those or a load command runs past the end.
pub fn parse(bytes: &[u8]) -> Option<Embedded> {
    if u32_at(bytes, 0, true)? != FAT_MAGIC {
        return parse_thin(bytes);
    }
    // fat_header (big-endian): magic, nfat_arch; then fat_arch: cputype, cpusubtype, offset, size, align.
    if u32_at(bytes, 4, true)? == 0 {
        return None;
    }
    let offset = u32_at(bytes, 16, true)? as usize;
    let size = u32_at(bytes, 20, true)? as usize;
    // A slice is a thin file: a universal file inside one is not a real one.
    parse_thin(bytes.get(offset..offset.checked_add(size)?)?)
}

fn parse_thin(bytes: &[u8]) -> Option<Embedded> {
    if u32_at(bytes, 0, false)? != MH_MAGIC_64 {
        return None;
    }
    let ncmds = u32_at(bytes, 16, false)?;
    let mut at = MACH_HEADER_64;
    let mut found = Embedded {
        plist: None,
        has_uuid: false,
    };
    for _ in 0..ncmds {
        let cmd = u32_at(bytes, at, false)?;
        let cmdsize = u32_at(bytes, at + 4, false)? as usize;
        if cmdsize < 8 || at.checked_add(cmdsize)? > bytes.len() {
            return None;
        }
        if cmd == LC_UUID {
            found.has_uuid = true;
        }
        if cmd == LC_SEGMENT_64 && name16(bytes, at + 8)? == b"__TEXT" {
            let nsects = u32_at(bytes, at + 64, false)? as usize;
            for i in 0..nsects {
                let sect = at + SEGMENT_COMMAND_64 + i * SECTION_64;
                if sect + SECTION_64 > at + cmdsize {
                    return None;
                }
                if name16(bytes, sect)? == b"__info_plist" {
                    let size = usize::try_from(u64_le(bytes, sect + 40)?).ok()?;
                    let offset = u32_at(bytes, sect + 48, false)? as usize;
                    found.plist = Some(bytes.get(offset..offset.checked_add(size)?)?.to_vec());
                }
            }
        }
        at += cmdsize;
    }
    Some(found)
}

/// The `<string>` that follows `<key>KEY</key>` in an XML plist, with the five XML entities decoded. A plain scan,
/// enough for the one flat dictionary build.rs embeds; `None` when the key is absent or not followed by a string.
pub fn plist_string(plist: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(plist).ok()?;
    let marker = format!("<key>{key}</key>");
    let rest = text[text.find(&marker)? + marker.len()..].trim_start();
    let rest = rest.strip_prefix("<string>")?;
    let value = &rest[..rest.find("</string>")?];
    Some(
        value
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLIST: &str = "<?xml version=\"1.0\"?><plist><dict>\n  <key>CFBundleIdentifier</key>\n  \
                         <string>com.voidfab.vulpine.reach</string><key>NSLocalNetworkUsageDescription</key>\
                         <string>LAN &amp; relay</string></dict></plist>";

    #[test]
    fn a_universal_file_inside_itself_is_refused() {
        // The first slice is the whole file.
        let mut bytes = Vec::new();
        for v in [FAT_MAGIC, 1, 0, 0, 0, 28, 0] {
            bytes.extend_from_slice(&v.to_be_bytes());
        }
        assert!(parse(&bytes).is_none());
    }

    fn push_name(out: &mut Vec<u8>, name: &str) {
        let mut raw = [0u8; 16];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        out.extend_from_slice(&raw);
    }

    /// A minimal thin arm64 Mach-O: header, LC_UUID, one __TEXT segment with `sections`, then the plist bytes.
    fn image(sections: &[&str], uuid: bool) -> Vec<u8> {
        let seg_size = SEGMENT_COMMAND_64 + sections.len() * SECTION_64;
        let ncmds = 1 + u32::from(uuid);
        let sizeofcmds = seg_size + if uuid { 24 } else { 0 };
        let data_at = MACH_HEADER_64 + sizeofcmds;
        let mut out = Vec::new();
        for v in [
            MH_MAGIC_64,
            0x0100_000c,
            0,
            2,
            ncmds,
            sizeofcmds as u32,
            0,
            0,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        if uuid {
            out.extend_from_slice(&LC_UUID.to_le_bytes());
            out.extend_from_slice(&24u32.to_le_bytes());
            out.extend_from_slice(&[7u8; 16]);
        }
        out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        out.extend_from_slice(&(seg_size as u32).to_le_bytes());
        push_name(&mut out, "__TEXT");
        out.extend_from_slice(&[0u8; 32]); // vmaddr, vmsize, fileoff, filesize
        out.extend_from_slice(&[0u8; 8]); // maxprot, initprot
        out.extend_from_slice(&(sections.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        for name in sections {
            push_name(&mut out, name);
            push_name(&mut out, "__TEXT");
            out.extend_from_slice(&0u64.to_le_bytes()); // addr
            out.extend_from_slice(&(PLIST.len() as u64).to_le_bytes());
            out.extend_from_slice(&(data_at as u32).to_le_bytes());
            out.extend_from_slice(&[0u8; 28]); // align, reloff, nreloc, flags, reserved1-3
        }
        assert_eq!(out.len(), data_at);
        out.extend_from_slice(PLIST.as_bytes());
        out
    }

    #[test]
    fn the_info_plist_section_is_found_and_read() {
        let found = parse(&image(&["__text", "__info_plist"], true)).expect("a Mach-O");
        assert!(found.has_uuid);
        assert_eq!(
            found.value("CFBundleIdentifier").as_deref(),
            Some(IDENTIFIER)
        );
        assert_eq!(found.value(USAGE_KEY).as_deref(), Some("LAN & relay"));
        assert_eq!(found.value("CFBundleName"), None);
    }

    #[test]
    fn an_image_without_the_section_says_so() {
        let found = parse(&image(&["__text"], false)).expect("a Mach-O");
        assert_eq!(found.plist, None);
        assert!(!found.has_uuid);
        assert_eq!(found.value(USAGE_KEY), None);
    }

    #[test]
    fn a_universal_file_reads_its_first_slice() {
        let thin = image(&["__info_plist"], true);
        let mut fat = Vec::new();
        for v in [FAT_MAGIC, 1, 0x0100_000c, 0, 4096, thin.len() as u32, 12] {
            fat.extend_from_slice(&v.to_be_bytes());
        }
        fat.resize(4096, 0);
        fat.extend_from_slice(&thin);
        assert_eq!(
            parse(&fat)
                .and_then(|e| e.value("CFBundleIdentifier"))
                .as_deref(),
            Some(IDENTIFIER)
        );
    }

    #[test]
    fn garbage_and_truncation_are_not_a_mach_o() {
        assert_eq!(parse(b"#!/bin/sh\n"), None);
        assert_eq!(parse(&[]), None);
        let whole = image(&["__info_plist"], true);
        assert_eq!(parse(&whole[..40]), None);
    }
}

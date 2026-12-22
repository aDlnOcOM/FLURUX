//! Read-only capabilities visible to this x64 process. Never dispatch based on this report.
use serde::Serialize;
use std::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};
use std::io;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetEnabledXStateFeatures() -> u64;
}

#[derive(Debug, Serialize)]
struct Cpu {
    vendor: &'static str,
    family: u32,
    model: u32,
    stepping: u32,
    guest: bool,
    osxsave: bool,
    xmm: bool,
    ymm: bool,
    zmm: bool,
    hardware: Vec<&'static str>,
    available: Vec<&'static str>,
}

fn describe(
    vendor: &[u8; 12],
    signature: u32,
    ecx: u32,
    edx: u32,
    ebx7: u32,
    xcr0: u64,
    enabled: u64,
) -> Cpu {
    let base = (signature >> 8) & 15;
    let family = base
        + if base == 15 {
            (signature >> 20) & 255
        } else {
            0
        };
    let model = ((signature >> 4) & 15)
        + if matches!(base, 6 | 15) {
            (signature >> 12) & 240
        } else {
            0
        };
    let osxsave = ecx & (3 << 26) == (3 << 26);
    let state = if osxsave { xcr0 & enabled } else { 0 };
    // Windows x64 preserves SSE state even on CPUs without XSAVE.
    let xmm = !osxsave || state & 2 != 0;
    let ymm = state & 6 == 6;
    let zmm = state & 0xe6 == 0xe6;
    let mut hardware = Vec::new();
    let mut available = Vec::new();
    let avx = ecx & (1 << 28) != 0 && ymm;
    let foundation = avx && zmm && ebx7 & (1 << 16) != 0;
    for (name, reg, bit, usable) in [
        ("SSE", edx, 25, xmm),
        ("SSE2", edx, 26, xmm),
        ("SSE3", ecx, 0, xmm),
        ("SSSE3", ecx, 9, xmm),
        ("SSE4.1", ecx, 19, xmm),
        ("SSE4.2", ecx, 20, xmm),
        ("AES-NI", ecx, 25, xmm),
        ("AVX", ecx, 28, ymm),
        ("FMA", ecx, 12, avx),
        ("BMI2", ebx7, 8, true),
        ("AVX2", ebx7, 5, avx),
        ("AVX512F", ebx7, 16, foundation),
        ("AVX512DQ", ebx7, 17, foundation),
        ("AVX512BW", ebx7, 30, foundation),
        ("AVX512VL", ebx7, 31, foundation),
    ] {
        if reg & (1u32 << bit) != 0 {
            hardware.push(name);
            if usable {
                available.push(name);
            }
        }
    }
    Cpu {
        vendor: match vendor {
            b"GenuineIntel" => "Intel",
            b"AuthenticAMD" => "AMD",
            _ => "other",
        },
        family,
        model,
        stepping: signature & 15,
        guest: ecx & (1 << 31) != 0,
        osxsave,
        xmm,
        ymm,
        zmm,
        hardware,
        available,
    }
}

pub fn emit() -> io::Result<()> {
    let root = __cpuid(0);
    if root.eax < 1 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut vendor = [0; 12];
    for (dest, word) in vendor
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([root.ebx, root.edx, root.ecx])
    {
        dest.copy_from_slice(&word.to_le_bytes());
    }
    let basic = __cpuid(1);
    let extended = if root.eax >= 7 {
        __cpuid_count(7, 0).ebx
    } else {
        0
    };
    let (xcr0, enabled) = if basic.ecx & (3 << 26) == (3 << 26) {
        // SAFETY: CPU supports XSAVE and OSXSAVE is enabled. Only XCR0 is queried.
        unsafe { (_xgetbv(0), GetEnabledXStateFeatures()) }
    } else {
        (0, 0)
    };
    let cpu = describe(
        &vendor, basic.eax, basic.ecx, basic.edx, extended, xcr0, enabled,
    );
    serde_json::to_writer(io::stdout().lock(), &cpu).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn os_and_hardware_must_agree() {
        for (ecx, xcr0, enabled) in [
            (7 << 26, 2, 6),
            (7 << 26, 6, 2),
            (1 << 28, 6, 6),
            (3 << 26, 6, 6),
        ] {
            let cpu = describe(b"GenuineIntel", 0x906ea, ecx, 0, 1 << 5, xcr0, enabled);
            assert_eq!(
                (cpu.vendor, cpu.family, cpu.model, cpu.stepping),
                ("Intel", 6, 158, 10)
            );
            assert!(cpu.hardware.contains(&"AVX2"));
            assert!(!cpu.available.contains(&"AVX2"));
        }
    }
    #[test]
    fn subgroups_and_aes_are_independent() {
        let cpu = describe(
            b"AuthenticAMD",
            0xa00f11,
            7 << 26,
            0,
            (1 << 16) | (1 << 5),
            0xe6,
            0xe6,
        );
        assert_eq!((cpu.vendor, cpu.family), ("AMD", 25));
        assert_eq!(cpu.available, ["AVX", "AVX2", "AVX512F"]);
        let masked = describe(b"Virtual CPU ", 0, 0, 0, 0, 0, 0);
        assert!(masked.available.is_empty());
        assert_eq!(masked.vendor, "other");
    }
}

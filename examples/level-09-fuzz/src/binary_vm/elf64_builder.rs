//! أداة بناء صور `ELF64` المهيكَلة مع طفرات ترويسات البرامج (`Program Headers`).

use level_09_crypto_pqc::binary_vm;

pub(super) struct PhdrSpec {
    pub(super) p_type: u32,
    pub(super) p_flags: u32,
    pub(super) p_offset: u64,
    pub(super) p_vaddr: u64,
    pub(super) p_filesz: u64,
    pub(super) p_memsz: u64,
    pub(super) p_align: u64,
}

pub(super) struct Elf64ImageBuilder {
    pub(super) elf: Vec<u8>,
    is_le: bool,
}

impl Elf64ImageBuilder {
    pub(super) fn new_base(is_le: bool) -> Self {
        let mut builder = Self {
            elf: vec![0u8; 0x3000],
            is_le,
        };
        if let Some(hdr) = builder.elf.get_mut(0..7) {
            hdr.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if is_le { 1 } else { 2 }, 1]);
        }
        builder.put_u16(16, 3); // ET_DYN
        builder.put_u16(18, if is_le { 0x3E } else { 0x16 });
        builder.put_u32(20, 1); // e_version = 1
        builder.put_u64(32, binary_vm::ELF64_HEADER_LEN as u64); // e_phoff = 64
        builder.put_u16(52, binary_vm::ELF64_HEADER_LEN as u16); // e_ehsize = 64
        builder.put_u16(54, binary_vm::ELF64_PHDR_MIN_SIZE); // e_phentsize = 56
        builder
    }

    pub(super) fn put_u16(&mut self, off: usize, value: u16) {
        let bytes = if self.is_le {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        if let Some(slot) = self.elf.get_mut(off..off + 2) {
            slot.copy_from_slice(&bytes);
        }
    }

    pub(super) fn put_u32(&mut self, off: usize, value: u32) {
        let bytes = if self.is_le {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        if let Some(slot) = self.elf.get_mut(off..off + 4) {
            slot.copy_from_slice(&bytes);
        }
    }

    pub(super) fn put_u64(&mut self, off: usize, value: u64) {
        let bytes = if self.is_le {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        if let Some(slot) = self.elf.get_mut(off..off + 8) {
            slot.copy_from_slice(&bytes);
        }
    }

    pub(super) fn write_phdr(&mut self, idx: usize, spec: PhdrSpec) {
        let base = binary_vm::ELF64_HEADER_LEN + idx * usize::from(binary_vm::ELF64_PHDR_MIN_SIZE);
        self.put_u32(base, spec.p_type);
        self.put_u32(base + 4, spec.p_flags);
        self.put_u64(base + 8, spec.p_offset);
        self.put_u64(base + 16, spec.p_vaddr);
        self.put_u64(base + 32, spec.p_filesz);
        self.put_u64(base + 40, spec.p_memsz);
        self.put_u64(base + 48, spec.p_align);
    }

    pub(super) fn write_default_rx_load(&mut self, idx: usize) {
        self.write_phdr(
            idx,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: binary_vm::PF_R | binary_vm::PF_X,
                p_offset: 0x1000,
                p_vaddr: 0x40_1000,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
    }

    pub(super) fn apply_valid_disjoint_load_segments(
        &mut self,
        first_page: u16,
        second_page_delta: u8,
        p_align_pow2: u8,
    ) {
        let rx = binary_vm::PF_R | binary_vm::PF_X;
        let rw = binary_vm::PF_R | binary_vm::PF_W;
        self.put_u16(56, 3);
        let align = match p_align_pow2 % 5 {
            0 => 0,
            1 => 1,
            2 => 0x1000,
            3 => 0x1_0000,
            _ => 0x20_0000,
        };
        let base_p0 = u64::from(first_page).max(1) * 0x1000;
        let delta = u64::from(second_page_delta).max(1) * 0x1000;
        // اختيار إزاحات ملف متطابقة مع vaddr modulo align (وعلى 4 KiB)
        let off0 = 0x1000u64;
        let vaddr0 = if align > 1 {
            (base_p0 & !(align - 1)).saturating_add(off0 % align)
        } else {
            base_p0
        };
        let off1 = 0x2000u64;
        let vaddr1 = if align > 1 {
            let next_base = vaddr0
                .saturating_add(delta)
                .checked_next_multiple_of(align)
                .unwrap_or(0x40_0000);
            next_base.saturating_add(off1 % align)
        } else {
            vaddr0.saturating_add(delta)
        };
        self.write_phdr(
            0,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rx,
                p_offset: off0,
                p_vaddr: vaddr0,
                p_filesz: 64,
                p_memsz: 64,
                p_align: align,
            },
        );
        self.write_phdr(
            1,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rw,
                p_offset: off1,
                p_vaddr: vaddr1,
                p_filesz: 64,
                p_memsz: 128,
                p_align: align,
            },
        );
        self.write_phdr(
            2,
            PhdrSpec {
                p_type: binary_vm::PT_GNU_STACK,
                p_flags: rw,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            },
        );
    }

    pub(super) fn apply_load_page_collision(
        &mut self,
        page_index: u16,
        offset_a: u16,
        offset_b: u16,
    ) {
        let rx = binary_vm::PF_R | binary_vm::PF_X;
        let rw = binary_vm::PF_R | binary_vm::PF_W;
        self.put_u16(56, 2);
        let page = u64::from(page_index).max(1) * 0x1000;
        let off_a = u64::from(offset_a & 0x07FF) + 0x200;
        let off_b = u64::from(offset_b & 0x07FF) + 0x200;
        self.write_phdr(
            0,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rx,
                p_offset: 0x1000 + off_a,
                p_vaddr: page + off_a,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
        self.write_phdr(
            1,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rw,
                p_offset: 0x2000 + off_b,
                p_vaddr: page + off_b,
                p_filesz: 64,
                p_memsz: 64,
                p_align: 0x1000,
            },
        );
    }

    pub(super) fn apply_align_congruence_failure(
        &mut self,
        non_power_of_two: bool,
        misalign_delta: u16,
    ) {
        let rx = binary_vm::PF_R | binary_vm::PF_X;
        self.put_u16(56, 1);
        let (p_offset, p_align) = if non_power_of_two {
            (0x1000, 0x3000)
        } else {
            let delta = u64::from(misalign_delta & 0x0FFF).max(1);
            (0x1000 + delta, 0x1000)
        };
        self.write_phdr(
            0,
            PhdrSpec {
                p_type: binary_vm::PT_LOAD,
                p_flags: rx,
                p_offset,
                p_vaddr: 0x40_1000,
                p_filesz: 64,
                p_memsz: 64,
                p_align,
            },
        );
    }

    pub(super) fn apply_executable_gnu_stack(&mut self, include_write: bool) {
        self.put_u16(56, 2);
        let stack_flags = if include_write {
            binary_vm::PF_R | binary_vm::PF_W | binary_vm::PF_X
        } else {
            binary_vm::PF_X
        };
        self.write_default_rx_load(0);
        self.write_phdr(
            1,
            PhdrSpec {
                p_type: binary_vm::PT_GNU_STACK,
                p_flags: stack_flags,
                p_offset: 0,
                p_vaddr: 0,
                p_filesz: 0,
                p_memsz: 0,
                p_align: 0,
            },
        );
    }

    pub(super) fn apply_shn_xindex_edge(
        &mut self,
        valid_shoff: bool,
        valid_shentsize: bool,
        truncate_shdr0: bool,
        sh_size: u8,
        sh_link: u8,
    ) {
        self.put_u16(56, 1);
        self.write_default_rx_load(0);
        let shoff: u64 = if valid_shoff { 0x2000 } else { 32 };
        let shentsize: u16 = if valid_shentsize { 64 } else { 32 };
        self.put_u64(40, shoff);
        self.put_u16(58, shentsize);
        self.put_u16(60, 0); // e_shnum = 0
        self.put_u16(62, binary_vm::SHN_XINDEX);
        if valid_shoff {
            let sh0 = shoff as usize;
            self.put_u64(sh0 + 32, u64::from(sh_size % 8));
            self.put_u32(sh0 + 40, u32::from(sh_link % 8));
            if truncate_shdr0 {
                self.elf.truncate(sh0 + 48);
            }
        }
    }

    pub(super) fn apply_extended_shnum_direct_shstrndx(
        &mut self,
        zero_shoff: bool,
        sh_size: u8,
        direct_shstrndx: u8,
    ) {
        self.put_u16(56, 1);
        self.write_default_rx_load(0);
        let shoff: u64 = if zero_shoff { 0 } else { 0x2000 };
        self.put_u64(40, shoff);
        self.put_u16(58, binary_vm::ELF64_SHDR_MIN_SIZE);
        self.put_u16(60, 0); // e_shnum = 0
        self.put_u16(62, u16::from(direct_shstrndx % 8));
        if !zero_shoff {
            let sh0 = shoff as usize;
            self.put_u64(sh0 + 32, u64::from(sh_size % 8));
        }
    }

    pub(super) fn apply_pn_xnum_extended_phdrs(
        &mut self,
        valid_shoff: bool,
        truncate_shdr0: bool,
        sh_info_count: u8,
        collide_pages: bool,
    ) {
        let rw = binary_vm::PF_R | binary_vm::PF_W;
        let real_phnum = u32::from(sh_info_count % 3);
        self.put_u16(56, binary_vm::PN_XNUM);
        let shoff: u64 = if valid_shoff { 0x2000 } else { 0 };
        self.put_u64(40, shoff);
        self.put_u16(58, binary_vm::ELF64_SHDR_MIN_SIZE);
        self.put_u16(60, 0); // e_shnum = 0
        self.put_u16(62, 0);
        if valid_shoff {
            let sh0 = shoff as usize;
            self.put_u64(sh0 + 32, 2); // sh_size = 2
            self.put_u32(sh0 + 44, real_phnum); // sh_info = real_phnum
            if truncate_shdr0 {
                self.elf.truncate(sh0 + 48);
            }
        }
        if real_phnum >= 1 {
            self.write_default_rx_load(0);
        }
        if real_phnum >= 2 {
            let second_vaddr = if collide_pages { 0x40_1200 } else { 0x40_2200 };
            self.write_phdr(
                1,
                PhdrSpec {
                    p_type: binary_vm::PT_LOAD,
                    p_flags: rw,
                    p_offset: 0x1200,
                    p_vaddr: second_vaddr,
                    p_filesz: 64,
                    p_memsz: 64,
                    p_align: 0x1000,
                },
            );
        }
    }
}

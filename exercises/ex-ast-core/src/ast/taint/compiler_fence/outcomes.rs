//! تمثيلات نتائج التصفير (`ZeroizeOutcome`) وحاجز المترجم (`FenceOutcome`).

#[derive(Clone, Copy, Default)]
pub(in crate::ast::taint) struct ZeroizeOutcome {
    pub(in crate::ast::taint) fallthrough_no_hit: bool,
    pub(in crate::ast::taint) fallthrough_with_hit: bool,
    pub(in crate::ast::taint) continue_no_hit: bool,
    pub(in crate::ast::taint) continue_with_hit: bool,
    pub(in crate::ast::taint) block_break_no_hit: u32,
    pub(in crate::ast::taint) block_break_with_hit: u32,
}

impl ZeroizeOutcome {
    pub(in crate::ast::taint) const fn exits() -> Self {
        Self {
            fallthrough_no_hit: false,
            fallthrough_with_hit: false,
            continue_no_hit: false,
            continue_with_hit: false,
            block_break_no_hit: 0,
            block_break_with_hit: 0,
        }
    }
    pub(in crate::ast::taint) const fn no_hit() -> Self {
        Self {
            fallthrough_no_hit: true,
            ..Self::exits()
        }
    }
    pub(in crate::ast::taint) const fn hit() -> Self {
        Self {
            fallthrough_with_hit: true,
            ..Self::exits()
        }
    }
    pub(in crate::ast::taint) const fn continues_no_hit() -> Self {
        Self {
            continue_no_hit: true,
            ..Self::exits()
        }
    }
    pub(in crate::ast::taint) const fn seq(self, next: Self) -> Self {
        let mut out = Self {
            fallthrough_no_hit: false,
            fallthrough_with_hit: false,
            continue_no_hit: self.continue_no_hit,
            continue_with_hit: self.continue_with_hit,
            block_break_no_hit: self.block_break_no_hit,
            block_break_with_hit: self.block_break_with_hit,
        };
        if self.fallthrough_no_hit {
            out.fallthrough_no_hit |= next.fallthrough_no_hit;
            out.fallthrough_with_hit |= next.fallthrough_with_hit;
            out.continue_no_hit |= next.continue_no_hit;
            out.continue_with_hit |= next.continue_with_hit;
            out.block_break_no_hit |= next.block_break_no_hit;
            out.block_break_with_hit |= next.block_break_with_hit;
        }
        if self.fallthrough_with_hit {
            out.fallthrough_with_hit |= next.fallthrough_no_hit || next.fallthrough_with_hit;
            out.continue_with_hit |= next.continue_no_hit || next.continue_with_hit;
            out.block_break_with_hit |= next.block_break_no_hit | next.block_break_with_hit;
        }
        out
    }
    pub(in crate::ast::taint) const fn union(self, other: Self) -> Self {
        Self {
            fallthrough_no_hit: self.fallthrough_no_hit || other.fallthrough_no_hit,
            fallthrough_with_hit: self.fallthrough_with_hit || other.fallthrough_with_hit,
            continue_no_hit: self.continue_no_hit || other.continue_no_hit,
            continue_with_hit: self.continue_with_hit || other.continue_with_hit,
            block_break_no_hit: self.block_break_no_hit | other.block_break_no_hit,
            block_break_with_hit: self.block_break_with_hit | other.block_break_with_hit,
        }
    }
    pub(in crate::ast::taint) const fn is_unconditional_on_continue(self) -> bool {
        (self.fallthrough_with_hit || self.continue_with_hit)
            && !self.fallthrough_no_hit
            && !self.continue_no_hit
            && self.block_break_no_hit == 0
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct FenceOutcome {
    // bit0: no_hit, bit1: dirty, bit2: hit, bit3: ret_hit, bit4: dirty_ret, bit5: ret_no_hit
    pub(super) ft: u8,
    pub(super) brk_no: u32,
    pub(super) brk_dirty: u32,
    pub(super) brk_hit: u32,
}

impl FenceOutcome {
    pub(super) const fn ft(ft: u8) -> Self {
        Self {
            ft,
            brk_no: 0,
            brk_dirty: 0,
            brk_hit: 0,
        }
    }
    pub(super) const fn exits() -> Self {
        Self::ft(0)
    }
    pub(super) const fn no_hit() -> Self {
        Self::ft(1)
    }
    pub(super) const fn dirty() -> Self {
        Self::ft(2)
    }
    pub(super) const fn hit() -> Self {
        Self::ft(4)
    }
    pub(super) const fn ret_no_hit() -> Self {
        Self::ft(32)
    }
    pub(super) const fn seq(self, n: Self) -> Self {
        let mut o = Self {
            ft: self.ft & 0b111000,
            brk_no: self.brk_no,
            brk_dirty: self.brk_dirty,
            brk_hit: self.brk_hit,
        };
        let n_pure_exit =
            (n.ft & 0b111111) == 0 && n.brk_no == 0 && n.brk_dirty == 0 && n.brk_hit == 0;
        if (self.ft & 1) != 0 {
            o.ft |= n.ft;
            o.brk_no |= n.brk_no;
            o.brk_dirty |= n.brk_dirty;
            o.brk_hit |= n.brk_hit;
        }
        if (self.ft & 2) != 0 {
            if (n.ft & 3) != 0 {
                o.ft |= 2;
            }
            o.ft |= n.ft & 0b011100;
            if (n.ft & 32) != 0 || n_pure_exit {
                o.ft |= 16;
            }
            o.brk_dirty |= n.brk_no | n.brk_dirty;
            o.brk_hit |= n.brk_hit;
        }
        if (self.ft & 4) != 0 {
            if (n.ft & 5) != 0 {
                o.ft |= 4;
            }
            o.ft |= n.ft & 0b011010;
            if (n.ft & 32) != 0 || n_pure_exit {
                o.ft |= 8;
            }
            o.brk_hit |= n.brk_no | n.brk_hit;
            o.brk_dirty |= n.brk_dirty;
        }
        o
    }
    pub(super) const fn union(self, b: Self) -> Self {
        Self {
            ft: self.ft | b.ft,
            brk_no: self.brk_no | b.brk_no,
            brk_dirty: self.brk_dirty | b.brk_dirty,
            brk_hit: self.brk_hit | b.brk_hit,
        }
    }
}

//! مكدسات منخفضة التخصيص مخصَّصة على المكدس لمدقّق بوابات `unsafe fn`.

use ex_ast_core::ast::macros::MAX_MACRO_RECURSION_DEPTH;
use ex_ast_core::shared::StackIdentBuf;

const INLINE_GENERICS_CAP: usize = 8;

pub(super) struct EnclosingGenerics<'a> {
    inline: [Option<&'a syn::Generics>; INLINE_GENERICS_CAP],
    len: usize,
    overflow: Vec<&'a syn::Generics>,
}

impl<'a> EnclosingGenerics<'a> {
    pub(super) const fn new() -> Self {
        Self {
            inline: [None; INLINE_GENERICS_CAP],
            len: 0,
            overflow: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, g: &'a syn::Generics) {
        if self.len < INLINE_GENERICS_CAP {
            self.inline[self.len] = Some(g);
        } else {
            self.overflow.push(g);
        }
        self.len += 1;
    }

    pub(super) fn pop(&mut self) {
        if self.len == 0 {
            return;
        }
        self.len -= 1;
        if self.len < INLINE_GENERICS_CAP {
            self.inline[self.len] = None;
        } else {
            self.overflow.pop();
        }
    }

    pub(super) fn any(&self, mut pred: impl FnMut(&syn::Generics) -> bool) -> bool {
        let inline_len = self.len.min(INLINE_GENERICS_CAP);
        for g in self.inline[..inline_len].iter().flatten() {
            if pred(g) {
                return true;
            }
        }
        self.overflow.iter().any(|g| pred(g))
    }

    pub(super) fn reborrow<'b>(&'b self) -> EnclosingGenerics<'b> {
        let mut out = EnclosingGenerics::new();
        let inline_len = self.len.min(INLINE_GENERICS_CAP);
        for g in self.inline[..inline_len].iter().flatten() {
            out.push(g);
        }
        for g in &self.overflow {
            out.push(g);
        }
        out
    }
}

pub(super) struct ActiveMacroStack {
    slots: [StackIdentBuf; MAX_MACRO_RECURSION_DEPTH],
    len: usize,
    overflow: Vec<String>,
}

impl ActiveMacroStack {
    pub(super) const fn new() -> Self {
        Self {
            slots: [StackIdentBuf::empty(); MAX_MACRO_RECURSION_DEPTH],
            len: 0,
            overflow: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, ident: &syn::Ident) -> bool {
        let buf = StackIdentBuf::format_ident(ident);
        if let Some(name) = buf.as_stripped_str() {
            for slot in &self.slots[..self.len] {
                if slot.as_stripped_str() == Some(name) {
                    return false;
                }
            }
            if self.len >= MAX_MACRO_RECURSION_DEPTH {
                return false;
            }
            self.slots[self.len] = buf;
            self.len += 1;
            true
        } else {
            let owned = ex_ast_core::shared::ident_to_owned_stripped(ident);
            if self.overflow.iter().any(|s| s == &owned) {
                return false;
            }
            self.overflow.push(owned);
            true
        }
    }

    pub(super) fn pop(&mut self, ident: &syn::Ident) {
        let buf = StackIdentBuf::format_ident(ident);
        if buf.as_stripped_str().is_some() {
            self.len = self.len.saturating_sub(1);
        } else {
            self.overflow.pop();
        }
    }
}

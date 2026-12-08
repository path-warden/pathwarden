//! Promotion requires one complete, ordered inventory scan of the same connection.
use pw_pathways::InventoryPage;

pub(crate) struct RecoveryScan {
    required: bool,
    next: Option<String>,
    clear: bool,
}

impl RecoveryScan {
    pub(crate) fn new(required: bool) -> Self {
        Self { required, next: None, clear: false }
    }

    pub(crate) fn required(&self) -> bool { self.required }
    pub(crate) fn quarantine(&mut self) {
        self.required = true;
        self.clear = false;
        self.next = None;
    }

    pub(crate) fn observe(&mut self, cursor: Option<&str>, page: &InventoryPage) -> bool {
        if page.recovery_required { self.required = true; }
        if cursor.is_none() {
            self.clear = !page.recovery_required;
        } else if cursor == self.next.as_deref() {
            self.clear &= !page.recovery_required;
        } else {
            self.clear = false;
        }
        self.next.clone_from(&page.next);
        if self.next.is_none() && self.clear { self.required = false; }
        self.required
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(next: Option<&str>, required: bool) -> InventoryPage {
        InventoryPage { entries: Vec::new(), next: next.map(str::to_owned), recovery_required: required }
    }

    #[test]
    fn quarantine_and_skipped_pages_prevent_promotion() {
        let mut scan = RecoveryScan::new(true);
        assert!(scan.observe(None, &page(Some("b"), false)));
        assert!(scan.observe(Some("b"), &page(None, true)));
        assert!(scan.observe(None, &page(Some("b"), false)));
        assert!(scan.observe(Some("wrong"), &page(None, false)));
        assert!(scan.observe(None, &page(Some("b"), false)));
        assert!(!scan.observe(Some("b"), &page(None, false)));
        assert!(scan.observe(None, &page(None, true)));
    }
}

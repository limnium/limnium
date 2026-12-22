//! Recovery-media UI helpers for Settings → Bootable recovery media.
//!
//! Pure form state, request building, and report formatting shared by
//! the Settings card and its unit tests — no GPUI types, so everything
//! here is unit-testable without a window. The daemon owns the actual
//! plan/write IPC (`Request::RecoveryMediaPlan` / `Request::
//! RecoveryMediaWrite`); the GUI never touches a device or file itself.
//!
//! Plan → exact plan-id confirmation → write → verify: planning is
//! read-only, and the write stays disabled until the user types the
//! exact plan id shown in the plan summary.

use std::fmt::Write as _;

use limnium_core::recovery_media::{RecoveryMediaPlan, RecoveryMediaReport};

use crate::geometry::fmt_bytes;
use crate::model::{RecoveryMediaPlanRequest, RecoveryMediaWriteRequest};

/// Honest offline/unavailable sentence.
#[must_use]
pub fn unavailable_message(offline: bool, what: &str) -> String {
    crate::search_ui::unavailable_message(offline, what)
}

/// Raw fields and result state for the recovery-media card.
#[derive(Debug, Clone, PartialEq)]
pub struct RecoveryMediaFlow {
    /// OS installer image path (source).
    pub image: String,
    /// Target block device (Unix) or regular image file path.
    pub device: String,
    /// Optional mounted volume directory for the recovery kit.
    pub kit_to: String,
    /// Latest read-only plan reply.
    pub plan: Option<RecoveryMediaPlan>,
    /// Typed confirmation: must equal the exact `plan_id` before write.
    pub confirm_input: String,
    /// Read the target back to verify the written SHA-256 (default on).
    pub verify: bool,
    pub plan_error: Option<String>,
    pub write_error: Option<String>,
    pub report: Option<RecoveryMediaReport>,
}

impl Default for RecoveryMediaFlow {
    fn default() -> Self {
        Self {
            image: String::new(),
            device: String::new(),
            kit_to: String::new(),
            plan: None,
            confirm_input: String::new(),
            verify: true,
            plan_error: None,
            write_error: None,
            report: None,
        }
    }
}

impl RecoveryMediaFlow {
    /// True when any plan, report, or error is displayed.
    #[must_use]
    pub fn has_state(&self) -> bool {
        self.plan.is_some()
            || self.plan_error.is_some()
            || self.report.is_some()
            || self.write_error.is_some()
    }

    /// Clear the plan, typed confirmation, report, and errors.
    pub fn reset_plan_state(&mut self) {
        self.plan = None;
        self.confirm_input.clear();
        self.plan_error = None;
        self.write_error = None;
        self.report = None;
    }

    /// Install a fresh read-only plan; any earlier confirmation or
    /// write report is cleared so a new plan always needs its own
    /// exact-id confirmation.
    pub fn set_plan(&mut self, plan: RecoveryMediaPlan) {
        self.reset_plan_state();
        self.plan = Some(plan);
    }

    /// Clear any plan/report and show a planning error.
    pub fn set_plan_error(&mut self, error: impl Into<String>) {
        self.reset_plan_state();
        self.plan_error = Some(error.into());
    }

    /// True only when the typed confirmation equals the displayed plan id.
    #[must_use]
    pub fn confirm_matches(&self) -> bool {
        self.plan
            .as_ref()
            .is_some_and(|plan| confirm_matches(plan, &self.confirm_input))
    }

    /// Record a write report (clears the typed confirmation; writing
    /// again needs a fresh exact-id confirmation).
    pub fn set_report(&mut self, report: RecoveryMediaReport) {
        self.report = Some(report);
        self.write_error = None;
        self.confirm_input.clear();
    }

    /// Record a write error.
    pub fn set_write_error(&mut self, error: impl Into<String>) {
        self.write_error = Some(error.into());
        self.report = None;
    }
}

/// One text input in the recovery-media card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMediaField {
    Image,
    Device,
    KitTo,
    Confirm,
}

impl RecoveryMediaField {
    /// Every field in display order.
    pub const ALL: [RecoveryMediaField; 4] = [
        RecoveryMediaField::Image,
        RecoveryMediaField::Device,
        RecoveryMediaField::KitTo,
        RecoveryMediaField::Confirm,
    ];

    /// Index into the app's per-field focus handles.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            RecoveryMediaField::Image => 0,
            RecoveryMediaField::Device => 1,
            RecoveryMediaField::KitTo => 2,
            RecoveryMediaField::Confirm => 3,
        }
    }

    /// Short label above the input.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            RecoveryMediaField::Image => "OS INSTALLER IMAGE (USER-SUPPLIED)",
            RecoveryMediaField::Device => "TARGET DEVICE OR FILE (OVERWRITTEN)",
            RecoveryMediaField::KitTo => "RECOVERY KIT VOLUME DIRECTORY (OPTIONAL)",
            RecoveryMediaField::Confirm => "TYPE THE EXACT PLAN ID TO CONFIRM",
        }
    }

    /// Placeholder shown when the input is empty.
    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            RecoveryMediaField::Image => "/path/to/os-installer.img",
            RecoveryMediaField::Device => "/dev/rdiskN, /dev/sdX, or /path/to/target.img",
            RecoveryMediaField::KitTo => "/Volumes/RECOVERY-KIT",
            RecoveryMediaField::Confirm => "64-hex plan id shown above",
        }
    }

    /// Read the field from the flow state.
    #[must_use]
    pub fn get(self, flow: &RecoveryMediaFlow) -> &str {
        match self {
            RecoveryMediaField::Image => &flow.image,
            RecoveryMediaField::Device => &flow.device,
            RecoveryMediaField::KitTo => &flow.kit_to,
            RecoveryMediaField::Confirm => &flow.confirm_input,
        }
    }

    /// Mutable access for the key handler.
    pub fn get_mut(self, flow: &mut RecoveryMediaFlow) -> &mut String {
        match self {
            RecoveryMediaField::Image => &mut flow.image,
            RecoveryMediaField::Device => &mut flow.device,
            RecoveryMediaField::KitTo => &mut flow.kit_to,
            RecoveryMediaField::Confirm => &mut flow.confirm_input,
        }
    }
}

/// Build a read-only plan request from the card fields.
///
/// # Errors
///
/// Empty image or target device/file path.
pub fn plan_request(
    image: &str,
    device: &str,
    kit_to: &str,
) -> Result<RecoveryMediaPlanRequest, String> {
    let image = image.trim();
    if image.is_empty() {
        return Err("enter the OS installer image path to plan recovery media".to_string());
    }
    let device = device.trim();
    if device.is_empty() {
        return Err(
            "enter the target device or image file path to plan recovery media".to_string(),
        );
    }
    let kit_to = kit_to.trim();
    Ok(RecoveryMediaPlanRequest {
        image: image.to_string(),
        device: device.to_string(),
        kit_to: (!kit_to.is_empty()).then(|| kit_to.to_string()),
    })
}

/// Exact plan-id confirmation check (leading/trailing whitespace ignored).
#[must_use]
pub fn confirm_matches(plan: &RecoveryMediaPlan, typed: &str) -> bool {
    !plan.plan_id.is_empty() && typed.trim() == plan.plan_id
}

/// Build a confirmed write request. One click is never enough: the
/// exact plan id must be typed first. The request writes exactly what
/// was planned (`plan.image`, `plan.target`, `plan.kit_to`).
///
/// # Errors
///
/// Empty or non-matching confirmation text.
pub fn write_request(
    plan: &RecoveryMediaPlan,
    typed_confirm: &str,
    verify: bool,
) -> Result<RecoveryMediaWriteRequest, String> {
    let typed = typed_confirm.trim();
    if typed.is_empty() {
        return Err("type the exact plan id to confirm this plan before writing".to_string());
    }
    if typed != plan.plan_id {
        return Err(
            "confirmation does not match this plan id — clear the plan and type the exact plan id shown above"
                .to_string(),
        );
    }
    Ok(RecoveryMediaWriteRequest {
        image: plan.image.clone(),
        device: plan.target.clone(),
        kit_to: plan.kit_to.clone(),
        confirm: plan.plan_id.clone(),
        verify,
        bin_dir: None,
    })
}

fn capacity_text(plan: &RecoveryMediaPlan) -> String {
    plan.target_capacity_bytes.map_or_else(
        || "capacity unknown".to_string(),
        |bytes| format!("capacity {} byte(s) ({})", bytes, fmt_bytes(bytes)),
    )
}

/// Deterministic plan summary lines: plan id, image size/SHA-256,
/// target kind/capacity, optional kit destination, and warnings.
#[must_use]
pub fn plan_lines(plan: &RecoveryMediaPlan) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "plan {} — read-only; nothing was written (type the plan id below to enable Write media)",
        plan.plan_id
    ));
    lines.push(format!(
        "image: {} · {} byte(s) ({}) · sha256 {}",
        plan.image,
        plan.image_bytes,
        fmt_bytes(plan.image_bytes),
        plan.image_sha256
    ));
    lines.push(format!(
        "target: {} · {} · {}",
        plan.target,
        plan.target_kind,
        capacity_text(plan)
    ));
    match &plan.kit_to {
        Some(kit) => lines.push(format!(
            "recovery kit: {kit}/limnium-recovery (written after the image write)"
        )),
        None => lines.push("recovery kit: not requested".to_string()),
    }
    for warning in &plan.warnings {
        lines.push(format!("warning: {warning}"));
    }
    lines
}

/// Deterministic write-report lines: bytes written, verification, kit
/// result, and warnings.
#[must_use]
pub fn report_lines(report: &RecoveryMediaReport) -> Vec<String> {
    let mut lines = Vec::new();
    let mut headline = format!(
        "recovery media write {} · {} byte(s) written to {} · sha256 {}",
        if report.ok { "OK" } else { "FAILED" },
        report.bytes_written,
        report.plan.target,
        report.sha256
    );
    if report.verified {
        let _ = write!(
            headline,
            " · verified (read back {})",
            report.verified_sha256.as_deref().unwrap_or("?")
        );
    } else if let Some(actual) = &report.verified_sha256 {
        let _ = write!(headline, " · verification FAILED (read back {actual})");
    } else {
        headline.push_str(" · verification skipped");
    }
    lines.push(headline);
    if let Some(kit) = &report.kit {
        let seq = kit
            .latest_seq
            .map_or_else(|| "none".to_string(), |seq| format!("#{seq}"));
        lines.push(format!(
            "recovery kit: {} · {} file(s) · latest snapshot {seq}",
            kit.bundle,
            kit.files.len()
        ));
    } else if report.plan.kit_to.is_some() {
        lines.push("recovery kit: not written (see warnings)".to_string());
    } else {
        lines.push("recovery kit: not requested".to_string());
    }
    for warning in &report.warnings {
        lines.push(format!("warning: {warning}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_plan() -> RecoveryMediaPlan {
        RecoveryMediaPlan {
            plan_id: "a".repeat(64),
            image: "/tmp/installer.img".to_string(),
            image_bytes: 4096,
            image_sha256: "b".repeat(64),
            target: "/tmp/target.img".to_string(),
            target_kind: "file".to_string(),
            target_capacity_bytes: Some(8192),
            kit_to: Some("/tmp/kit".to_string()),
            warnings: vec![
                "target file already exists and its 8192 existing byte(s) will be overwritten"
                    .to_string(),
            ],
        }
    }

    fn sample_report(plan: RecoveryMediaPlan, ok: bool, verified: bool) -> RecoveryMediaReport {
        RecoveryMediaReport {
            plan,
            bytes_written: 4096,
            sha256: "b".repeat(64),
            verified,
            verified_sha256: verified.then(|| "b".repeat(64)),
            kit: None,
            ok,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn plan_request_validates_paths_and_optional_kit() {
        let error = plan_request("  ", "/tmp/t", "").expect_err("image required");
        assert!(error.contains("installer image"), "{error}");
        let error = plan_request("/tmp/i", " ", "").expect_err("device required");
        assert!(error.contains("target device"), "{error}");
        let request = plan_request(" /tmp/i ", " /tmp/t ", "  ").expect("no kit");
        assert_eq!(request.image, "/tmp/i");
        assert_eq!(request.device, "/tmp/t");
        assert_eq!(request.kit_to, None);
        let request = plan_request("/tmp/i", "/tmp/t", " /tmp/kit ").expect("kit");
        assert_eq!(request.kit_to.as_deref(), Some("/tmp/kit"));
    }

    #[test]
    fn confirm_gating_and_write_request_use_exact_plan_id_and_planned_paths() {
        let plan = sample_plan();
        assert!(!confirm_matches(&plan, ""));
        assert!(!confirm_matches(&plan, "aaaa"));
        assert!(confirm_matches(&plan, &plan.plan_id));
        assert!(
            confirm_matches(&plan, &format!("  {}  ", plan.plan_id)),
            "surrounding whitespace ignored"
        );

        assert!(write_request(&plan, "", true).is_err());
        let error = write_request(&plan, "wrong", true).expect_err("wrong confirm");
        assert!(error.contains("does not match"), "{error}");
        let request =
            write_request(&plan, &format!(" {} ", plan.plan_id), false).expect("exact confirm");
        assert_eq!(request.image, plan.image);
        assert_eq!(request.device, plan.target);
        assert_eq!(request.kit_to, plan.kit_to);
        assert_eq!(request.confirm, plan.plan_id);
        assert!(!request.verify);
        assert_eq!(request.bin_dir, None);

        let mut flow = RecoveryMediaFlow::default();
        assert!(flow.verify, "verify defaults on");
        assert!(!flow.confirm_matches(), "nothing planned yet");
        flow.set_plan(plan.clone());
        assert!(!flow.confirm_matches());
        flow.confirm_input = format!("  {}  ", plan.plan_id);
        assert!(flow.confirm_matches());
        // A new plan clears any earlier confirmation.
        flow.set_plan(plan.clone());
        assert!(!flow.confirm_matches());
        flow.confirm_input = plan.plan_id.clone();
        flow.set_report(sample_report(plan.clone(), true, true));
        assert!(!flow.confirm_matches(), "report clears typed confirmation");
        assert!(flow.report.is_some());
        flow.set_write_error("boom");
        assert!(flow.report.is_none());
        assert_eq!(flow.write_error.as_deref(), Some("boom"));
        flow.set_plan_error("bad image");
        assert!(flow.plan.is_none());
        assert_eq!(flow.plan_error.as_deref(), Some("bad image"));
        flow.confirm_input = "leftover".to_string();
        flow.reset_plan_state();
        assert!(!flow.has_state());
        assert_eq!(flow.confirm_input, "");
    }

    #[test]
    fn plan_and_report_lines_are_deterministic_and_informative() {
        let plan = sample_plan();
        let lines = plan_lines(&plan).join("\n");
        assert!(lines.contains(&plan.plan_id), "{lines}");
        assert!(lines.contains(&plan.image), "{lines}");
        assert!(lines.contains("4096 byte(s)"), "{lines}");
        assert!(lines.contains(&plan.image_sha256), "{lines}");
        assert!(lines.contains(&plan.target), "{lines}");
        assert!(lines.contains("file"), "{lines}");
        assert!(lines.contains("8192"), "{lines}");
        assert!(lines.contains("/tmp/kit/limnium-recovery"), "{lines}");
        assert!(lines.contains("warning: "), "{lines}");
        assert!(lines.contains("read-only"), "{lines}");

        let ok = sample_report(plan.clone(), true, true);
        let lines = report_lines(&ok).join("\n");
        assert!(lines.contains("write OK"), "{lines}");
        assert!(lines.contains("verified (read back"), "{lines}");
        assert!(lines.contains("not written (see warnings)"), "{lines}");

        let failed = sample_report(plan.clone(), false, false);
        let lines = report_lines(&failed).join("\n");
        assert!(lines.contains("write FAILED"), "{lines}");
        assert!(lines.contains("verification skipped"), "{lines}");

        let mut no_kit_plan = plan;
        no_kit_plan.kit_to = None;
        no_kit_plan.target_capacity_bytes = None;
        let lines = plan_lines(&no_kit_plan).join("\n");
        assert!(lines.contains("not requested"), "{lines}");
        assert!(lines.contains("capacity unknown"), "{lines}");
        assert!(lines.contains("recovery kit: not requested"), "{lines}");
    }
}

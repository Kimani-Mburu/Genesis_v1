//! Typed response actions and the guardrails that gate them.
//!
//! Actions are a closed set (FR-R2). Nothing here runs a command: this crate
//! only decides whether an action may proceed and describes its effect for a
//! dry run (FR-R3). Safe mode, the protected-device list and the hourly
//! quarantine cap come from SEC-9 and FR-R7.

use std::collections::{BTreeSet, VecDeque};

use nexus_core::{DeviceId, UnixSeconds};

const HOUR_SECONDS: u64 = 3600;

/// An action the system is allowed to take. This is a closed allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Tell an operator something.
    Notify {
        /// Message text.
        message: String,
    },
    /// Attach a tag to a device.
    TagDevice {
        /// Device to tag.
        device: DeviceId,
        /// Tag to add.
        tag: String,
    },
    /// Ask an operator to approve a proposed change.
    RequestApproval {
        /// What is being proposed.
        summary: String,
    },
    /// Isolate a device from the network.
    Quarantine {
        /// Device to isolate.
        device: DeviceId,
    },
}

impl Action {
    /// True when the action can disrupt a device or service.
    #[must_use]
    pub fn is_disruptive(&self) -> bool {
        matches!(self, Self::Quarantine { .. })
    }

    /// Describes what the action would do, without doing it.
    #[must_use]
    pub fn dry_run(&self) -> String {
        match self {
            Self::Notify { message } => format!("Would notify operators: {message}"),
            Self::TagDevice { device, tag } => format!("Would tag {device} with {tag:?}"),
            Self::RequestApproval { summary } => format!("Would request approval: {summary}"),
            Self::Quarantine { device } => format!("Would isolate {device} from the network"),
        }
    }
}

/// Why an action was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// Safe mode disables all automated actions.
    SafeMode,
    /// The device is on the protected list.
    ProtectedDevice,
    /// The hourly quarantine cap has been reached.
    RateLimited,
}

/// The outcome of checking an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The action may run now.
    Allowed,
    /// The action may run only after an operator approves it.
    NeedsApproval,
    /// The action must not run.
    Denied(DenyReason),
}

/// Applies guardrails to proposed actions.
#[derive(Debug, Default)]
pub struct Guardrails {
    protected: BTreeSet<DeviceId>,
    max_quarantines_per_hour: u32,
    recent_quarantines: VecDeque<UnixSeconds>,
    safe_mode: bool,
}

impl Guardrails {
    /// Creates guardrails with an hourly quarantine cap.
    #[must_use]
    pub fn new(max_quarantines_per_hour: u32) -> Self {
        Self {
            max_quarantines_per_hour,
            ..Self::default()
        }
    }

    /// Marks a device as one automation may never isolate.
    pub fn protect(&mut self, device: DeviceId) {
        self.protected.insert(device);
    }

    /// Turns safe mode on or off.
    pub fn set_safe_mode(&mut self, on: bool) {
        self.safe_mode = on;
    }

    /// Records that a quarantine ran, so it counts against the cap.
    pub fn record_quarantine(&mut self, now: UnixSeconds) {
        self.recent_quarantines.push_back(now);
    }

    /// Decides whether `action` may run.
    ///
    /// `autonomous` is true only when the policy for the affected devices has
    /// been explicitly marked as allowed to act without approval.
    pub fn check(&mut self, action: &Action, now: UnixSeconds, autonomous: bool) -> Decision {
        if self.safe_mode {
            return Decision::Denied(DenyReason::SafeMode);
        }
        if let Action::Quarantine { device } = action {
            if self.protected.contains(device) {
                return Decision::Denied(DenyReason::ProtectedDevice);
            }
            self.expire(now);
            let used = u32::try_from(self.recent_quarantines.len()).unwrap_or(u32::MAX);
            if used >= self.max_quarantines_per_hour {
                return Decision::Denied(DenyReason::RateLimited);
            }
        }
        if action.is_disruptive() && !autonomous {
            Decision::NeedsApproval
        } else {
            Decision::Allowed
        }
    }

    fn expire(&mut self, now: UnixSeconds) {
        while let Some(oldest) = self.recent_quarantines.front() {
            if now.0.saturating_sub(oldest.0) >= HOUR_SECONDS {
                self.recent_quarantines.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: UnixSeconds = UnixSeconds(10_000);

    fn quarantine(id: u64) -> Action {
        Action::Quarantine {
            device: DeviceId(id),
        }
    }

    #[test]
    fn harmless_actions_are_allowed() {
        let mut g = Guardrails::new(3);
        let notify = Action::Notify {
            message: "new device".into(),
        };
        assert_eq!(g.check(&notify, NOW, false), Decision::Allowed);
    }

    #[test]
    fn disruptive_actions_need_approval_unless_autonomous() {
        let mut g = Guardrails::new(3);
        assert_eq!(g.check(&quarantine(1), NOW, false), Decision::NeedsApproval);
        assert_eq!(g.check(&quarantine(1), NOW, true), Decision::Allowed);
    }

    #[test]
    fn protected_devices_are_never_isolated() {
        let mut g = Guardrails::new(3);
        g.protect(DeviceId(7));
        assert_eq!(
            g.check(&quarantine(7), NOW, true),
            Decision::Denied(DenyReason::ProtectedDevice)
        );
    }

    #[test]
    fn safe_mode_denies_everything() {
        let mut g = Guardrails::new(3);
        g.set_safe_mode(true);
        let notify = Action::Notify {
            message: "x".into(),
        };
        assert_eq!(
            g.check(&notify, NOW, true),
            Decision::Denied(DenyReason::SafeMode)
        );
    }

    #[test]
    fn quarantine_cap_applies_per_hour() {
        let mut g = Guardrails::new(2);
        g.record_quarantine(UnixSeconds(9_000));
        g.record_quarantine(UnixSeconds(9_500));
        assert_eq!(
            g.check(&quarantine(1), NOW, true),
            Decision::Denied(DenyReason::RateLimited)
        );
        let later = UnixSeconds(9_000 + HOUR_SECONDS);
        assert_eq!(g.check(&quarantine(1), later, true), Decision::Allowed);
    }

    #[test]
    fn dry_run_describes_without_acting() {
        let text = Action::TagDevice {
            device: DeviceId(3),
            tag: "camera".into(),
        }
        .dry_run();
        assert_eq!(text, "Would tag dev-3 with \"camera\"");
    }
}

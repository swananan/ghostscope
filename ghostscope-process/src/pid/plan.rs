use super::{HelperPidNamespace, PidViews};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidFilterSpec {
    /// Compare against host TGID from `bpf_get_current_pid_tgid() >> 32`.
    HostTgid { filter_pid: u32 },
    /// Compare against TGID in a specific PID namespace via `bpf_get_ns_current_pid_tgid`.
    NamespaceTgid {
        filter_pid: u32,
        pid_ns: HelperPidNamespace,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct RuntimePidPlanInput<'a> {
    pub target_pid_views: Option<&'a PidViews>,
    pub self_pid_views: Option<&'a PidViews>,
    pub in_container: bool,
    pub helper_supported: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimePidPlan {
    pub pid_filter: Option<PidFilterSpec>,
    pub special_vars_pid_ns: Option<HelperPidNamespace>,
    pub proc_offsets_pid_ns: Option<HelperPidNamespace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidModeFailFast {
    pub proc_pid: u32,
}

pub fn build_runtime_pid_plan(
    input: RuntimePidPlanInput<'_>,
) -> Result<RuntimePidPlan, PidModeFailFast> {
    let mut plan = RuntimePidPlan::default();

    let target_ns = input
        .target_pid_views
        .filter(|_| input.helper_supported)
        .and_then(PidViews::helper_pid_ns);

    if let Some(views) = input.target_pid_views {
        // A single NSpid in a private namespace may only be the local PID.
        // The caller's namespace can supply special variables, but cannot
        // establish the target's host TGID.
        plan.pid_filter = Some(match target_ns {
            Some(pid_ns) if input.in_container || views.host_pid != views.proc_pid => {
                PidFilterSpec::NamespaceTgid {
                    filter_pid: views.container_pid.unwrap_or(views.proc_pid),
                    pid_ns,
                }
            }
            _ if !input.in_container
                || views.has_explicit_host_mapping()
                || views.is_initial_pid_namespace() =>
            {
                PidFilterSpec::HostTgid {
                    filter_pid: views.host_pid,
                }
            }
            _ => {
                return Err(PidModeFailFast {
                    proc_pid: views.proc_pid,
                })
            }
        });
    }

    if input.helper_supported {
        let fallback = if input.target_pid_views.is_none() || input.in_container {
            input.self_pid_views.and_then(PidViews::helper_pid_ns)
        } else {
            None
        };
        plan.special_vars_pid_ns = target_ns.or(fallback);
        // Use the target namespace for offsets only when filtering by its local TGID.
        plan.proc_offsets_pid_ns = match plan.pid_filter {
            Some(PidFilterSpec::NamespaceTgid { pid_ns, .. }) => Some(pid_ns),
            _ => fallback,
        };
    }

    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PidNamespaceId, PidResolveSource, INITIAL_PID_NAMESPACE_INO};

    fn make_pid_views(proc_pid: u32, host_pid: u32) -> PidViews {
        PidViews {
            proc_pid,
            host_pid,
            container_pid: None,
            pid_ns: None,
            nspid_chain: None,
            source: PidResolveSource::DirectProcStatus,
        }
    }

    #[test]
    fn host_filter_is_selected_when_pids_match_without_helper() {
        let pid_views = make_pid_views(321, 321);
        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: Some(&pid_views),
            self_pid_views: None,
            in_container: false,
            helper_supported: false,
        })
        .unwrap();

        assert_eq!(
            plan.pid_filter,
            Some(PidFilterSpec::HostTgid { filter_pid: 321 })
        );
        assert_eq!(plan.special_vars_pid_ns, None);
        assert_eq!(plan.proc_offsets_pid_ns, None);
    }

    #[test]
    fn namespace_filter_is_selected_when_helper_is_available() {
        let pid_views = PidViews {
            proc_pid: 321,
            host_pid: 4321,
            container_pid: Some(17),
            pid_ns: Some(PidNamespaceId {
                dev: Some(1),
                inode: 2,
            }),
            nspid_chain: Some(vec![4321, 321, 17]),
            source: PidResolveSource::DirectProcStatus,
        };

        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: Some(&pid_views),
            self_pid_views: None,
            in_container: true,
            helper_supported: true,
        })
        .unwrap();

        assert_eq!(
            plan.pid_filter,
            Some(PidFilterSpec::NamespaceTgid {
                filter_pid: 17,
                pid_ns: HelperPidNamespace { dev: 1, inode: 2 },
            })
        );
        assert_eq!(
            plan.special_vars_pid_ns,
            Some(HelperPidNamespace { dev: 1, inode: 2 })
        );
        assert_eq!(
            plan.proc_offsets_pid_ns,
            Some(HelperPidNamespace { dev: 1, inode: 2 })
        );
    }

    #[test]
    fn inode_only_namespace_can_use_an_explicit_host_mapping() {
        let mut views = make_pid_views(321, 4321);
        views.nspid_chain = Some(vec![4321, 321]);
        views.pid_ns = Some(PidNamespaceId {
            dev: None,
            inode: 2,
        });
        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: Some(&views),
            self_pid_views: None,
            in_container: true,
            helper_supported: true,
        })
        .unwrap();
        assert_eq!(
            plan.pid_filter,
            Some(PidFilterSpec::HostTgid { filter_pid: 4321 })
        );
        assert_eq!(plan.special_vars_pid_ns, None);
        assert_eq!(plan.proc_offsets_pid_ns, None);
    }

    #[test]
    fn helper_support_alone_cannot_establish_a_host_pid_in_a_private_namespace() {
        let mut target = make_pid_views(17, 17);
        target.nspid_chain = Some(vec![17]);
        target.container_pid = Some(17);
        let mut caller = make_pid_views(2, 2);
        caller.pid_ns = Some(PidNamespaceId {
            dev: Some(4),
            inode: 42,
        });
        for namespace in [
            None,
            Some(PidNamespaceId {
                dev: None,
                inode: 42,
            }),
        ] {
            target.pid_ns = namespace;
            assert_eq!(
                build_runtime_pid_plan(RuntimePidPlanInput {
                    target_pid_views: Some(&target),
                    self_pid_views: Some(&caller),
                    in_container: true,
                    helper_supported: true,
                }),
                Err(PidModeFailFast { proc_pid: 17 })
            );
        }
    }

    #[test]
    fn target_mode_uses_self_namespace_for_special_vars_and_proc_offsets() {
        let self_pid_views = PidViews {
            proc_pid: 123,
            host_pid: 456,
            container_pid: Some(123),
            pid_ns: Some(PidNamespaceId {
                dev: Some(7),
                inode: 8,
            }),
            nspid_chain: Some(vec![456, 123]),
            source: PidResolveSource::DirectProcStatus,
        };

        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: None,
            self_pid_views: Some(&self_pid_views),
            in_container: true,
            helper_supported: true,
        })
        .unwrap();

        assert_eq!(plan.pid_filter, None);
        assert_eq!(plan.special_vars_pid_ns, self_pid_views.helper_pid_ns());
        assert_eq!(plan.proc_offsets_pid_ns, self_pid_views.helper_pid_ns());
    }

    #[test]
    fn target_mode_uses_self_namespace_when_container_detection_misses() {
        let self_pid_views = PidViews {
            proc_pid: 123,
            host_pid: 456,
            container_pid: Some(123),
            pid_ns: Some(PidNamespaceId {
                dev: Some(7),
                inode: 8,
            }),
            nspid_chain: Some(vec![456, 123]),
            source: PidResolveSource::DirectProcStatus,
        };

        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: None,
            self_pid_views: Some(&self_pid_views),
            in_container: false,
            helper_supported: true,
        })
        .unwrap();

        assert_eq!(plan.pid_filter, None);
        assert_eq!(plan.special_vars_pid_ns, self_pid_views.helper_pid_ns());
        assert_eq!(plan.proc_offsets_pid_ns, self_pid_views.helper_pid_ns());
    }

    #[test]
    fn fail_fast_in_container_without_helper_or_explicit_host_mapping() {
        let pid_views = make_pid_views(321, 321);
        assert_eq!(
            build_runtime_pid_plan(RuntimePidPlanInput {
                target_pid_views: Some(&pid_views),
                self_pid_views: None,
                in_container: true,
                helper_supported: false,
            }),
            Err(PidModeFailFast { proc_pid: 321 })
        );
    }

    #[test]
    fn initial_pid_namespace_disables_fail_fast_without_helper() {
        let pid_views = PidViews {
            proc_pid: 321,
            host_pid: 321,
            container_pid: None,
            pid_ns: Some(PidNamespaceId {
                dev: Some(1),
                inode: INITIAL_PID_NAMESPACE_INO,
            }),
            nspid_chain: None,
            source: PidResolveSource::DirectProcStatus,
        };

        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: Some(&pid_views),
            self_pid_views: None,
            in_container: true,
            helper_supported: false,
        })
        .unwrap();

        assert_eq!(
            plan.pid_filter,
            Some(PidFilterSpec::HostTgid { filter_pid: 321 })
        );
    }

    #[test]
    fn explicit_host_mapping_disables_fail_fast_without_helper() {
        let pid_views = PidViews {
            proc_pid: 321,
            host_pid: 12345,
            container_pid: Some(321),
            pid_ns: None,
            nspid_chain: Some(vec![12345, 321]),
            source: PidResolveSource::DirectProcStatus,
        };

        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: Some(&pid_views),
            self_pid_views: None,
            in_container: true,
            helper_supported: false,
        })
        .unwrap();

        assert_eq!(
            plan.pid_filter,
            Some(PidFilterSpec::HostTgid { filter_pid: 12345 })
        );
    }

    #[test]
    fn proc_offsets_stays_on_current_proc_view_for_host_filter() {
        let pid_views = PidViews {
            proc_pid: 321,
            host_pid: 4321,
            container_pid: Some(17),
            pid_ns: Some(PidNamespaceId {
                dev: Some(1),
                inode: 2,
            }),
            nspid_chain: Some(vec![4321, 321, 17]),
            source: PidResolveSource::DirectProcStatus,
        };

        let plan = build_runtime_pid_plan(RuntimePidPlanInput {
            target_pid_views: Some(&pid_views),
            self_pid_views: None,
            in_container: true,
            helper_supported: false,
        })
        .unwrap();

        assert_eq!(plan.proc_offsets_pid_ns, None);
    }
}

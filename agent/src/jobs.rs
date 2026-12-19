//! Dispatch of management jobs received from the server, enforcing this host's own policy.

use crate::{pkg, services, users};
use pubkey_common::JobOp;
use tokio::sync::Mutex;

/// What this host's config.toml allows. The server can never widen it.
#[derive(Default, Clone)]
pub struct Policy {
    pub packages: Option<&'static str>,
    pub services: bool,
    pub users: bool,
    pub allow_users: Vec<String>,
    pub deny_users: Vec<String>,
    pub allow_privileged_groups: bool,
    pub protected_services: Vec<String>,
    pub service_allowlist: Vec<String>,
    pub protected_packages: Vec<String>,
}

/// One package-manager run at a time (they take locks and would fail or corrupt state otherwise).
static PKG_LOCK: Mutex<()> = Mutex::const_new(());

pub async fn run(pol: &Policy, op: JobOp) -> (bool, String) {
    if let Err(e) = op.validate() {
        return (false, format!("refused: {e}"));
    }
    match op.feature() {
        "packages" => {
            let Some(mgr) = pol.packages else { return (false, "package management is not enabled in this agent's config.toml".into()) };
            let _g = PKG_LOCK.lock().await;
            pkg::run(mgr, &op, &pol.protected_packages).await
        }
        "services" => {
            if !pol.services {
                return (false, "service management is not enabled in this agent's config.toml".into());
            }
            services::run(&op, &pol.protected_services, &pol.service_allowlist).await
        }
        _ => {
            if !pol.users {
                return (false, "user management is not enabled in this agent's config.toml".into());
            }
            users::run(&op, &users::Policy { allow_users: &pol.allow_users, deny_users: &pol.deny_users, allow_privileged_groups: pol.allow_privileged_groups }).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_features_and_bad_input_are_refused() {
        let pol = Policy::default();
        let (ok, m) = run(&pol, JobOp::PkgList).await;
        assert!(!ok && m.contains("not enabled"), "{m}");
        let (ok, m) = run(&pol, JobOp::ServiceList).await;
        assert!(!ok && m.contains("not enabled"), "{m}");
        let (ok, m) = run(&pol, JobOp::UserList).await;
        assert!(!ok && m.contains("not enabled"), "{m}");
        let (ok, m) = run(&pol, JobOp::PkgInstall { names: vec!["--help".into()] }).await;
        assert!(!ok && m.contains("refused"), "{m}");
    }
}

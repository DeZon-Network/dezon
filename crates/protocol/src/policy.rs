use crate::{pos, Domain, Secret, Signed};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    Private,
    Public,
    Published,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Read,
    Publish,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub domain: Domain,
    pub colony: String,
    pub hive: String,
    pub owner: String,
    pub operator: String,
    pub mode: AccessMode,
    pub version: u64,
    pub active: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub domain: Domain,
    pub colony: String,
    pub hive: String,
    pub version: u64,
    pub action: Action,
    pub holder: String,
    pub expires: u64,
}
pub type Grant = Signed<Scope>;
impl Policy {
    pub fn grant(
        &self,
        issuer: &Secret,
        holder: String,
        action: Action,
        expires: u64,
    ) -> Result<Grant> {
        ensure!(
            pos::public_key(issuer)? == self.owner,
            "only Hive owner can grant"
        );
        pos::parse_key(&holder)?;
        Signed::new(
            issuer,
            "grant/v1",
            Scope {
                domain: self.domain.clone(),
                colony: self.colony.clone(),
                hive: self.hive.clone(),
                version: self.version,
                action,
                holder,
                expires,
            },
        )
    }
    /// The transport must authenticate the holder by verifying a signed request.
    pub fn authorize(
        &self,
        action: Action,
        holder: &str,
        grant: Option<&Grant>,
        now: u64,
    ) -> Result<()> {
        if action == Action::Read && self.mode != AccessMode::Private {
            return Ok(());
        }
        ensure!(self.active, "inactive");
        pos::parse_key(holder)?;
        if self.mode == AccessMode::Public {
            return Ok(());
        }
        let g = grant.context("ACCESS_REQUIRED")?;
        g.verify("grant/v1")?;
        let v = &g.message;
        ensure!(
            g.key == self.owner
                && v.domain == self.domain
                && v.colony == self.colony
                && v.hive == self.hive
                && v.version == self.version
                && v.action == action
                && v.holder == holder
                && now < v.expires,
            "ACCESS_DENIED"
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{generate, pos::public_key};
    #[test]
    fn matrix_and_revocation() -> Result<()> {
        let owner = generate();
        let key = public_key(&generate())?;
        for mode in [
            AccessMode::Private,
            AccessMode::Published,
            AccessMode::Public,
        ] {
            let mut p = Policy {
                domain: Domain::new("local", &0)?,
                colony: "a".into(),
                hive: "north".into(),
                owner: public_key(&owner)?,
                operator: key.clone(),
                mode,
                version: 1,
                active: true,
            };
            for action in [Action::Read, Action::Publish] {
                let open = mode == AccessMode::Public
                    || (action == Action::Read && mode == AccessMode::Published);
                assert_eq!(p.authorize(action, &key, None, 10).is_ok(), open);
                let g = p.grant(&owner, key.clone(), action, 11)?;
                p.authorize(action, &key, Some(&g), 10)?;
                if !open {
                    assert!(p.authorize(action, &key, Some(&g), 11).is_err());
                    assert!(p.authorize(action, "other", Some(&g), 10).is_err());
                    p.version += 1;
                    assert!(p.authorize(action, &key, Some(&g), 10).is_err());
                }
            }
        }
        assert!(serde_json::from_str::<AccessMode>("\"mixed\"").is_err());
        Ok(())
    }
}

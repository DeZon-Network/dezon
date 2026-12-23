use dezon_beta::registry::*;
use dezon_protocol::{generate, policy::*, pos::public_key, Domain};
#[test]
fn discovery_and_rotation() -> anyhow::Result<()> {
    let domain = Domain::new("local", &1)?;
    let owner = public_key(&generate())?;
    let mut reg = Registry::default();
    let old = public_key(&generate())?;
    let hive = HiveSpec {
        limits: None,
        id: "north".into(),
        owner: owner.clone(),
        operator: old.clone(),
    };
    for (i, mode) in [
        AccessMode::Private,
        AccessMode::Public,
        AccessMode::Published,
    ]
    .into_iter()
    .enumerate()
    {
        let salt = format!("{i:064x}");
        let request = Registration {
            salt,
            mode,
            first: hive.clone(),
            payer: owner.clone(),
            cap: "1000000000000000000".into(),
        };
        let tx = format!("tx{i}");
        let id = reg.register(&domain, &owner, &request, &tx)?;
        assert!(reg.register(&domain, &owner, &request, &tx).is_err());
        let c = reg.lookup("registration_tx_hash", &tx)?;
        assert_eq!(id, c.id);
        assert_eq!(reg.lookup("genesis_hash", &c.graph.genesis)?.id, id);
        let c = reg.entries.get_mut(&id).unwrap();
        assert!(c.add(&domain, &owner, &hive).is_err());
        let next = public_key(&generate())?;
        c.update(&owner, "north", 1, &next, true)?;
        assert!(c.update(&owner, "north", 1, &old, true).is_err());
        assert_eq!(c.hives["north"].operator, next);
        assert_eq!(c.hives["north"].mode, mode);
    }
    assert_eq!(reg.owned(&owner).len(), 3);
    Ok(())
}

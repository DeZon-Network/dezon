use dezon_hive::*;
use dezon_protocol::{generate, packet::*, policy::*, pos::public_key, Domain, Signed};
#[tokio::test]
async fn privacy_retry_restart() -> anyhow::Result<()> {
    for mode in [
        AccessMode::Public,
        AccessMode::Private,
        AccessMode::Published,
    ] {
        let dir = tempfile::tempdir()?;
        let owner = generate();
        let sensor = generate();
        let key = public_key(&sensor)?;
        let p = Policy {
            domain: Domain::new("local", &0)?,
            colony: "c".into(),
            hive: "a".into(),
            owner: public_key(&owner)?,
            operator: public_key(&owner)?,
            mode,
            version: 1,
            active: true,
        };
        let enc = (mode == AccessMode::Private).then_some([7; 32]);
        let path = dir.path().join("log.sqlite");
        let mut edge = Edge::open(&path, p.clone(), owner, enc).await?;
        let msg = Reading {
            domain: p.domain.clone(),
            colony: p.colony.clone(),
            hive: p.hive.clone(),
            version: 1,
            topic: "secret-temp".into(),
            sequence: 1,
            timestamp: 1000,
            sample: Sample::Number(12.5),
        };
        let mut input = Submission {
            reading: Signed::new(&sensor, "reading/v1", msg.clone())?,
            grant: None,
        };
        if mode != AccessMode::Public {
            assert!(edge.ingest(&input, 10).await.is_err());
            input.grant = Some(p.grant(&owner, key.clone(), Action::Publish, 14)?);
        }
        let id = edge.ingest(&input, 10).await?;
        assert_eq!(edge.ingest(&input, 10).await?, id);
        let mut conflict = msg;
        conflict.timestamp = 0;
        let mut bad = input.clone();
        bad.reading = Signed::new(&sensor, "reading/v1", conflict)?;
        assert!(edge.ingest(&bad, 10).await.is_err());
        drop(edge);
        let mut edge = Edge::open(&path, p.clone(), owner, enc).await?;
        let packet = edge.seal(11, true).await?.unwrap();
        assert!(edge.seal(12, true).await?.is_none());
        assert_eq!(edge.ingest(&input, 11).await?, id);
        assert_eq!(packet.decode(enc.as_ref())?[0].message.timestamp, 1000);
        if mode == AccessMode::Private {
            assert!(packet.decode(None).is_err());
            assert!(packet.decode(Some(&[8; 32])).is_err());
            assert!(!String::from_utf8_lossy(&packet.data).contains("secret-temp"));
            assert!(edge
                .fetch(&packet.header.message.digest, None, 11)
                .await
                .is_err());
        } else {
            edge.fetch(&packet.header.message.digest, None, 11).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn timed_seal_outbox_and_expiry() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let sk = generate();
    let policy = Policy {
        domain: Domain::new("local", &0)?,
        colony: "c".into(),
        hive: "h".into(),
        owner: public_key(&sk)?,
        operator: public_key(&sk)?,
        mode: AccessMode::Public,
        version: 1,
        active: true,
    };
    let mut edge = Edge::open(&dir.path().join("edge.sqlite"), policy.clone(), sk, None).await?;
    let msg = Reading {
        domain: policy.domain,
        colony: "c".into(),
        hive: "h".into(),
        version: 1,
        topic: "t".into(),
        sequence: 1,
        timestamp: 1000,
        sample: Sample::Opaque(vec![2; 1024]),
    };
    let input = Submission {
        reading: Signed::new(&sk, "reading/v1", msg)?,
        grant: None,
    };
    edge.ingest(&input, 1).await?;
    assert!(edge.seal(120, false).await?.is_none());
    let packet = edge.seal(121, false).await?.unwrap();
    let id = packet.header.message.digest;
    edge.prune(900_000).await?;
    assert_eq!(edge.outbox().await?.unwrap().header.message.digest, id);
    edge.finalized(&id, 900_001).await?;
    assert!(edge.outbox().await?.is_none());
    edge.fetch(&id, None, 900_002).await?;
    edge.prune(1_200_000).await?;
    assert!(edge.fetch(&id, None, 1_200_000).await.is_err());
    Ok(())
}

#[tokio::test]
async fn offline_admission_is_bounded_and_survives_restart() -> anyhow::Result<()> {
    for mode in [
        AccessMode::Private,
        AccessMode::Published,
        AccessMode::Public,
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("offline.sqlite");
        let sk = generate();
        let p = Policy {
            domain: Domain::new("local", &0)?,
            colony: "c".into(),
            hive: "h".into(),
            owner: public_key(&sk)?,
            operator: public_key(&sk)?,
            mode,
            version: 1,
            active: true,
        };
        let key = (mode == AccessMode::Private).then_some([9; 32]);
        let mut edge = Edge::open(&path, p.clone(), sk, key).await?;
        assert!(edge.offline_admission(100).await.is_err());
        edge.record_policy(Some(&p), 100).await?;
        drop(edge);
        let mut edge = Edge::open(&path, p.clone(), sk, key).await?;
        assert!(edge.offline_admission(99).await.is_err());
        edge.offline_admission(159).await?;
        assert_eq!(
            edge.offline_admission(160).await.is_ok(),
            mode == AccessMode::Public
        );
        assert_eq!(
            edge.offline_admission(3700).await.is_ok(),
            mode == AccessMode::Public
        );
        let mut revoked = p.clone();
        revoked.version += 1;
        edge.record_policy(Some(&revoked), 110).await?;
        assert!(edge.offline_admission(111).await.is_err());
        edge.record_policy(Some(&p), 112).await?;
        edge.record_policy(None, 113).await?;
        assert!(edge.offline_admission(114).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn offline_grant_expiry_and_signed_retry() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("published.sqlite");
    let sk = generate();
    let worker = generate();
    let sensor = generate();
    let p = Policy {
        domain: Domain::new("local", &0)?,
        colony: "c".into(),
        hive: "h".into(),
        owner: public_key(&sk)?,
        operator: public_key(&sk)?,
        mode: AccessMode::Published,
        version: 1,
        active: true,
    };
    let mut edge = Edge::open(&path, p.clone(), sk, None).await?;
    edge.record_policy(Some(&p), 100).await?;
    let reading = Reading {
        domain: p.domain.clone(),
        colony: p.colony.clone(),
        hive: p.hive.clone(),
        version: 1,
        sequence: 1,
        topic: "humidity".into(),
        timestamp: 100,
        sample: Sample::Number(42.),
    };
    let submission = Submission {
        reading: Signed::new(&sensor, "reading/v1", reading)?,
        grant: Some(p.grant(&sk, public_key(&sensor)?, Action::Publish, 105)?),
    };
    edge.offline_admission(105).await?;
    assert!(edge.ingest(&submission, 105).await.is_err());
    let mut submission = submission;
    submission.grant = Some(p.grant(&sk, public_key(&sensor)?, Action::Publish, 200)?);
    let receipt = edge.ingest(&submission, 106).await?;
    edge.record_policy(Some(&p), 107).await?;
    let h = edge.seal_due(107, 1).await?.unwrap().header;
    let digest = &h.message.digest;
    assert_eq!(edge.status(&receipt).await?.as_ref(), Some(digest));
    assert_eq!(edge.stage(digest).await?, "sealed");
    let wrong = Signed::new(&worker, "ingest/v1", "other".to_string())?;
    assert!(edge.prepare_delivery(&h, wrong, None, 7).await.is_err());
    assert!(edge.delivery(&h).await?.is_none());
    let ok = Signed::new(&worker, "ingest/v1", dezon_protocol::hash(&h)?)?;
    let receipt = edge.prepare_delivery(&h, ok, None, 7).await?;
    drop(edge);
    let mut edge = Edge::open(&path, p, sk, None).await?;
    assert_eq!(
        edge.delivery(&h).await?.unwrap().signature,
        receipt.signature
    );
    edge.proposed(digest).await?;
    assert_eq!(edge.stage(digest).await?, "proposed");
    edge.finalized(digest, 109).await?;
    assert_eq!(edge.stage(digest).await?, "finalized");
    assert!(edge.delivery(&h).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn journal_quota_refuses_uncommitted_readings() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("quota.sqlite");
    let sk = generate();
    let policy = Policy {
        domain: Domain::new("local", &0)?,
        colony: "c".into(),
        hive: "h".into(),
        owner: public_key(&sk)?,
        operator: public_key(&sk)?,
        mode: AccessMode::Public,
        version: 1,
        active: true,
    };
    let mut edge = Edge::open(&path, policy.clone(), sk, None).await?;
    edge.limit_database(1).await?;
    let mut accepted = Vec::new();
    for sequence in 1..=1024 {
        let reading = Reading {
            domain: policy.domain.clone(),
            colony: "c".into(),
            hive: "h".into(),
            version: 1,
            sequence,
            topic: "t".into(),
            timestamp: sequence,
            sample: Sample::Opaque(vec![2; 1024]),
        };
        let sub = Submission {
            reading: Signed::new(&sk, "reading/v1", reading)?,
            grant: None,
        };
        match edge.ingest(&sub, sequence).await {
            Ok(id) => accepted.push(id),
            Err(e) => {
                assert!(e.to_string().contains("full"), "{e}");
                assert!(!accepted.is_empty());
                drop(edge);
                let mut edge = Edge::open(&path, policy, sk, None).await?;
                for id in accepted {
                    assert_eq!(edge.status(&id).await?, None);
                }
                // Increasing the cap permits the exact refused reading to be retried.
                edge.limit_database(4).await?;
                let id = edge.ingest(&sub, sequence).await?;
                assert_eq!(edge.ingest(&sub, sequence).await?, id);
                return Ok(());
            }
        }
    }
    panic!("expected journal to reach its cap")
}

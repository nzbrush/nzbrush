use crate::handlers::tests::{sample_nzb, test_history_record, TestApiHarness};
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::AddJobOptions;

#[tokio::test]
async fn mark_as_completed_preserves_files_and_skips_live_jobs() {
    let api = TestApiHarness::new(false).await;
    let engine = &api.engine;
    let id = engine
        .add_nzb_bytes(
            "item.nzb",
            sample_nzb().as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let mut job = engine.get_job(&id).unwrap().unwrap();
    let mut hist = test_history_record(&id, "item", "Failed", 100);
    hist.fail_message = "Unpacking failed".into();
    engine.upsert_history_record(&hist).unwrap();
    let query = "mode=history&name=mark_as_completed";
    assert_eq!(
        api.post_form_json(query, &[("value", &id)]).await["status"],
        false
    );
    assert_eq!(engine.get_job(&id).unwrap().unwrap().status, job.status);
    job.status = JobStatus::Failed;
    job.fail_message = hist.fail_message;
    engine.update_job_record(&job).unwrap();
    std::fs::create_dir_all(&job.work_dir).unwrap();
    let file = job.work_dir.join("keep.mkv");
    std::fs::write(&file, b"keep").unwrap();
    let second = test_history_record("imported", "imported", "Failed", 200);
    engine.upsert_history_record(&second).unwrap();
    let ids = format!("{id}, imported, {id}");
    let resp = api
        .post_form_json(query, &[("value", &ids), ("del_files", "1")])
        .await;
    assert_eq!(resp["status"], true);
    assert_eq!(resp["updated"], 2);
    assert_eq!(
        api.get_json_params(query, &[("value", &id)]).await["updated"],
        0
    );
    for key in [&*id, "imported"] {
        let h = engine.get_history_item(key).unwrap().unwrap();
        assert_eq!(h.status, "Completed");
        assert!(h.fail_message.is_empty());
    }
    let completed = engine.get_job(&id).unwrap().unwrap();
    assert_eq!(completed.status, JobStatus::Completed);
    assert!(!completed.published);
    assert!(completed.fail_message.is_empty());
    assert!(!engine.history_retry_available(&id));
    engine.queue_repair().unwrap();
    assert!(engine.list_active_jobs().unwrap().is_empty());
    assert_eq!(std::fs::read(file).unwrap(), b"keep");
}

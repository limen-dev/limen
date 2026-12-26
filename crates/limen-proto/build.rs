fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = "../../proto";
    tonic_prost_build::configure()
        // Payloads that are passed on as they are: shared, not copied.
        .bytes(".limen.v1.TunnelFrame.data")
        .bytes(".limen.v1.RecordingChunk.data")
        .bytes(".limen.v1.IngestRequest.events")
        .compile_protos(
            &[
                format!("{root}/limen/v1/audit.proto"),
                format!("{root}/limen/v1/control.proto"),
                format!("{root}/limen/v1/tunnel.proto"),
                format!("{root}/limen/manage/v1/manage.proto"),
            ],
            &[root.to_owned()],
        )?;
    println!("cargo:rerun-if-changed={root}");
    Ok(())
}

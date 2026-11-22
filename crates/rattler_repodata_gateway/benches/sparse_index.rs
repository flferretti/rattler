use std::fmt::Write;

use bytes::Bytes;
use criterion::{Criterion, criterion_group, criterion_main};
use rattler_conda_types::Channel;
use rattler_repodata_gateway::sparse::SparseRepoData;
use url::Url;

fn bench_sparse_index(c: &mut Criterion) {
    let mut json = String::from(r#"{"packages.conda":{"#);
    for i in 0..50_000 {
        if i > 0 {
            json.push(',');
        }
        write!(
            json,
            r#""example-package-{i:05}-1.0.0-h1234567_0.conda":{{}}"#
        )
        .unwrap();
    }
    json.push_str("}}");

    let bytes = Bytes::from(json);
    let channel = Channel::from_url(Url::parse("https://example.com/").unwrap());
    c.bench_function("sparse_index/50000_records", |b| {
        b.iter(|| {
            SparseRepoData::from_bytes(channel.clone(), "noarch", bytes.clone(), None).unwrap()
        });
    });
}

criterion_group!(benches, bench_sparse_index);
criterion_main!(benches);

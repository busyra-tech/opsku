use chrono::Utc;
use hmac::{Hmac, Mac};
use opsku_protocol::{S3UploadConfig, sha256_hex};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn sigv4_authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    host: &str,
    canonical_uri: &str,
    payload_sha256: &str,
    amz_date: &str,
) -> String {
    let date_stamp = &amz_date[..8];
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request =
        format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}");
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

pub async fn upload_object(
    cfg: &S3UploadConfig,
    object_name: &str,
    bytes: Vec<u8>,
) -> Result<(String, Option<String>), String> {
    let endpoint = cfg.endpoint.trim_end_matches('/');
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err("s3.endpoint must start with https:// or http://".into());
    }
    let host = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();

    let key = match cfg
        .prefix
        .as_deref()
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty())
    {
        Some(prefix) => format!("{prefix}/{object_name}"),
        None => object_name.to_string(),
    };
    let canonical_uri = format!("/{}/{key}", cfg.bucket.trim_matches('/'));
    let url = format!("{endpoint}{canonical_uri}");

    let now = Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let payload_hash = sha256_hex(&bytes);
    let auth = sigv4_authorization(
        &cfg.access_key_id,
        &cfg.secret_access_key,
        &cfg.region,
        &host,
        &canonical_uri,
        &payload_hash,
        &amz_date,
    );

    let client = reqwest::Client::new();
    let res = client
        .put(&url)
        .header("Host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("Authorization", auth)
        .header("Content-Type", "application/gzip")
        .body(bytes)
        .send()
        .await
        .map_err(|e| format!("s3 upload request failed: {e}"))?;

    if !res.status().is_success() {
        let st = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(format!("s3 upload returned HTTP {st}: {body}"));
    }
    let etag = res
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_matches('"').to_string());
    Ok((key, etag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_authorization_produces_valid_64hex_signature() {
        let auth = sigv4_authorization(
            "AKIAEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "s3.amazonaws.com",
            "/my-bucket/backup.tar.gz",
            &sha256_hex(b"hello"),
            "20261210T010000Z",
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261210/us-east-1/s3/aws4_request"
        ));
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

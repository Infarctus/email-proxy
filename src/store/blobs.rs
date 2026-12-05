use super::*;

impl Store {
    pub fn blob_path(&self, msg_id: &str) -> PathBuf {
        self.config.blobs_dir().join(format!("{msg_id}.eml"))
    }

    pub(super) fn blob_path_checked(&self, msg_id: &str) -> Result<PathBuf, StoreError> {
        let valid = Self::validate_msg_id(msg_id)?;
        Ok(self.blob_path(&valid))
    }

    pub(super) fn is_gzip(bytes: &[u8]) -> bool {
        bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
    }

    fn compress_gzip(raw: &[u8]) -> Result<Vec<u8>, StoreError> {
        let mut encoder =
            GzEncoder::new(Vec::with_capacity(raw.len() / 3 + 64), Compression::new(4));
        encoder.write_all(raw)?;
        Ok(encoder.finish()?)
    }

    pub(super) fn decompress_if_gzip(&self, disk_bytes: Vec<u8>) -> Result<Vec<u8>, StoreError> {
        if !Self::is_gzip(&disk_bytes) {
            return Ok(disk_bytes);
        }
        let max_out = self.config.max_message_bytes.saturating_add(65536) as u64;
        let mut decoder = GzDecoder::new(&disk_bytes[..]).take(max_out + 1);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        if out.len() as u64 > max_out {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Decompressed message exceeds safety limit",
            )));
        }
        Ok(out)
    }

    pub(super) fn write_blob_atomic(
        &self,
        msg_id: &str,
        raw: &[u8],
    ) -> Result<(PathBuf, usize), StoreError> {
        let compressed = Self::compress_gzip(raw)?;
        let disk_len = compressed.len();
        let blobs_dir = self.config.blobs_dir();
        let tmp_name = format!(".tmp-{}-{}", msg_id, Uuid::new_v4());
        let tmp_path = blobs_dir.join(tmp_name);
        let final_path = self.blob_path(msg_id);

        let write_result = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(&compressed)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, &final_path)?;
            if let Ok(dir) = File::open(&blobs_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(StoreError::Io(e));
        }
        Ok((final_path, disk_len))
    }

    pub(super) fn unlink_blobs(&self, ids: &[String]) -> usize {
        let mut count = 0;
        for id in ids {
            let Ok(p) = self.blob_path_checked(id) else {
                continue;
            };
            match fs::remove_file(&p) {
                Ok(()) => count += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(path = %p.display(), error = %e, "Failed to unlink blob"),
            }
        }
        count
    }
}

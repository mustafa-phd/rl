const DEFAULT_S3_MAX_OBJECTS: usize = 1_024;
const DEFAULT_S3_MAX_VERSIONS: usize = 16;
const DEFAULT_S3_MAX_MULTIPART: usize = 128;
const DEFAULT_S3_MAX_PARTS: usize = 1_000;
const DEFAULT_S3_MAX_PART_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_S3_MAX_OBJECT_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_S3_MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;

/// سقوف سعة وحجم مخزن كائنات `S3` بحقول خاصة وقيم افتراضية آمنة عبر [`Default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S3BucketLimits {
    max_objects: usize,
    max_versions_per_key: usize,
    max_multipart_uploads: usize,
    max_parts_per_upload: usize,
    max_part_bytes: usize,
    max_multipart_total_bytes: usize,
    max_object_bytes: usize,
    max_total_bytes: usize,
}

impl Default for S3BucketLimits {
    fn default() -> Self {
        Self {
            max_objects: DEFAULT_S3_MAX_OBJECTS,
            max_versions_per_key: DEFAULT_S3_MAX_VERSIONS,
            max_multipart_uploads: DEFAULT_S3_MAX_MULTIPART,
            max_parts_per_upload: DEFAULT_S3_MAX_PARTS,
            max_part_bytes: DEFAULT_S3_MAX_PART_BYTES,
            max_multipart_total_bytes: DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES,
            max_object_bytes: DEFAULT_S3_MAX_OBJECT_BYTES,
            max_total_bytes: DEFAULT_S3_MAX_TOTAL_BYTES,
        }
    }
}

impl S3BucketLimits {
    pub const fn with_max_objects(mut self, max_objects: usize) -> Self {
        self.max_objects = if max_objects == 0 { 1 } else { max_objects };
        self
    }

    pub const fn with_max_versions_per_key(mut self, max_versions_per_key: usize) -> Self {
        self.max_versions_per_key = if max_versions_per_key == 0 {
            1
        } else {
            max_versions_per_key
        };
        self
    }

    pub const fn with_max_multipart_uploads(mut self, max_multipart_uploads: usize) -> Self {
        self.max_multipart_uploads = if max_multipart_uploads == 0 {
            1
        } else {
            max_multipart_uploads
        };
        self
    }

    pub const fn with_max_parts_per_upload(mut self, max_parts_per_upload: usize) -> Self {
        self.max_parts_per_upload = if max_parts_per_upload == 0 {
            1
        } else {
            max_parts_per_upload
        };
        self
    }

    pub const fn with_max_part_bytes(mut self, max_part_bytes: usize) -> Self {
        self.max_part_bytes = if max_part_bytes == 0 {
            1
        } else {
            max_part_bytes
        };
        self
    }

    pub const fn with_max_multipart_total_bytes(
        mut self,
        max_multipart_total_bytes: usize,
    ) -> Self {
        self.max_multipart_total_bytes = if max_multipart_total_bytes == 0 {
            1
        } else {
            max_multipart_total_bytes
        };
        self
    }

    pub const fn with_max_object_bytes(mut self, max_object_bytes: usize) -> Self {
        self.max_object_bytes = if max_object_bytes == 0 {
            1
        } else {
            max_object_bytes
        };
        self
    }

    pub const fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.max_total_bytes = if max_total_bytes == 0 {
            1
        } else {
            max_total_bytes
        };
        self
    }

    pub const fn max_objects(&self) -> usize {
        self.max_objects
    }
    pub const fn max_versions_per_key(&self) -> usize {
        self.max_versions_per_key
    }
    pub const fn max_multipart_uploads(&self) -> usize {
        self.max_multipart_uploads
    }
    pub const fn max_parts_per_upload(&self) -> usize {
        self.max_parts_per_upload
    }
    pub const fn max_part_bytes(&self) -> usize {
        self.max_part_bytes
    }
    pub const fn max_multipart_total_bytes(&self) -> usize {
        self.max_multipart_total_bytes
    }
    pub const fn max_object_bytes(&self) -> usize {
        self.max_object_bytes
    }
    pub const fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }
}

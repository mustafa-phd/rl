-- Migration 0001: Core content, append-only revisions, slug redirects, and taxonomies.

CREATE TABLE IF NOT EXISTS contents (
    id                    TEXT PRIMARY KEY,
    kind                  TEXT NOT NULL CHECK (kind IN ('post', 'page')),
    slug                  TEXT NOT NULL UNIQUE,
    author_id             TEXT NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('draft', 'published', 'archived')),
    published_revision_id TEXT,
    version               INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contents_status_updated
    ON contents (status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_contents_author_id
    ON contents (author_id);

CREATE TABLE IF NOT EXISTS content_revisions (
    id          TEXT PRIMARY KEY,
    content_id  TEXT NOT NULL REFERENCES contents(id) ON DELETE CASCADE,
    title       TEXT NOT NULL,
    body_md     TEXT NOT NULL,
    editor_id   TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revisions_content_created
    ON content_revisions (content_id, created_at DESC);

CREATE TABLE IF NOT EXISTS slug_redirects (
    old_slug    TEXT PRIMARY KEY,
    content_id  TEXT NOT NULL REFERENCES contents(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS taxonomies (
    id    TEXT PRIMARY KEY,
    kind  TEXT NOT NULL CHECK (kind IN ('category', 'tag')),
    slug  TEXT NOT NULL UNIQUE,
    name  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS content_taxonomies (
    content_id   TEXT NOT NULL REFERENCES contents(id) ON DELETE CASCADE,
    taxonomy_id  TEXT NOT NULL REFERENCES taxonomies(id) ON DELETE CASCADE,
    PRIMARY KEY (content_id, taxonomy_id)
);

CREATE INDEX IF NOT EXISTS idx_content_taxonomies_taxonomy
    ON content_taxonomies (taxonomy_id, content_id);

-- Burn after first download, the uploader's choice per file. 0: an ordinary link. 1: the next
-- full download claims it. 2: claimed; the bytes are being served once and the file goes at
-- the next sweep. A state of its own rather than `state = 'deleted'`, so the one download
-- already under way finishes before the object is removed.
ALTER TABLE files ADD COLUMN burn INTEGER NOT NULL DEFAULT 0;

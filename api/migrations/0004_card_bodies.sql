-- 0004: C56 card bodies. A draft holds each card's text fields in its locale
-- (doc 29 Card bodies); card_ids stays as the ordered id list derived from
-- them. Drafts made before this have no bodies and cannot be submitted
-- until edited.
ALTER TABLE content_draft
  ADD COLUMN cards jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(cards) = 'array' AND jsonb_array_length(cards) <= 100);

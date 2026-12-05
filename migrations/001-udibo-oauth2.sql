DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = current_schema() AND table_name = 'oauth_clients' AND column_name = 'grants'
  ) THEN
    RAISE EXCEPTION '001-udibo-oauth2 has already been applied to this database';
  END IF;
END
$$;

ALTER TABLE oauth_clients DROP CONSTRAINT oauth_clients_pkey;
ALTER TABLE oauth_clients ADD CONSTRAINT oauth_clients_pkey PRIMARY KEY (client_id);
ALTER TABLE oauth_clients
  ALTER COLUMN client_secret DROP NOT NULL,
  ALTER COLUMN redirect_uri DROP NOT NULL,
  ADD COLUMN grants text[] NOT NULL DEFAULT '{}',
  ADD COLUMN user_id uuid;

UPDATE oauth_clients SET
  client_secret = CASE
    WHEN client_secret = '' THEN NULL
    ELSE encode(sha256(convert_to(client_secret, 'UTF8')), 'hex')
  END,
  grants = CASE
    WHEN client_secret = '' THEN '{}'::text[]
    ELSE '{authorization_code,refresh_token}'::text[]
  END;

DELETE FROM oauth_authorization_codes;
ALTER TABLE oauth_authorization_codes
  ALTER COLUMN redirect_uri DROP NOT NULL,
  ADD COLUMN scope text,
  ADD COLUMN code_challenge text,
  ADD COLUMN code_challenge_method text,
  ADD COLUMN nonce text,
  ADD COLUMN authentication_context jsonb;

ALTER TABLE oauth_tokens
  ALTER COLUMN access_token_expires_on DROP NOT NULL,
  ALTER COLUMN refresh_token DROP NOT NULL,
  ALTER COLUMN refresh_token_expires_on DROP NOT NULL,
  ALTER COLUMN user_id DROP NOT NULL,
  ADD COLUMN scope text,
  ADD COLUMN authorization_code text,
  ADD COLUMN code_verifier_hash text,
  ADD COLUMN family_id text,
  ADD COLUMN family_created_at timestamp with time zone,
  ADD COLUMN revoked_at timestamp with time zone,
  ADD COLUMN rotated_at timestamp with time zone,
  ADD COLUMN authentication_context jsonb;

UPDATE oauth_tokens SET
  access_token = encode(sha256(convert_to(access_token, 'UTF8')), 'hex'),
  refresh_token = encode(sha256(convert_to(refresh_token, 'UTF8')), 'hex'),
  family_id = id::text;

CREATE UNIQUE INDEX oauth_tokens_access_token ON oauth_tokens USING btree (access_token);
CREATE UNIQUE INDEX oauth_tokens_refresh_token ON oauth_tokens USING btree (refresh_token);
CREATE INDEX oauth_tokens_family_id ON oauth_tokens USING btree (family_id);
CREATE INDEX oauth_tokens_authorization_code ON oauth_tokens USING btree (authorization_code);

-- A revoked rotation family stays revoked, so a successor that a concurrent
-- rotation saves after the revocation is stored already revoked.
CREATE TABLE oauth_revoked_families (
  family_id text PRIMARY KEY,
  revoked_at timestamp with time zone NOT NULL DEFAULT now()
);

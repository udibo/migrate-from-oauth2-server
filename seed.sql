-- Synthetic data for local runs and tests. Never put real users here.

INSERT INTO oauth_clients (client_id, client_secret, redirect_uri) VALUES
  ('example-client', 'example-secret', 'http://localhost:3001/callback');

-- The upstream example compares passwords as stored, so these are plain text.
INSERT INTO users (id, username, password) VALUES
  ('2f0e5a8c-6a8e-4c5e-9a4e-5a6f1c2b3d01', 'alice', 'alice-password'),
  ('2f0e5a8c-6a8e-4c5e-9a4e-5a6f1c2b3d02', 'bob', 'bob-password');

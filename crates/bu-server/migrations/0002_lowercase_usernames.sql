-- Usernames are lower case everywhere. Case-insensitive uniqueness already
-- holds (users_username_key), so this rewrite cannot collide.
UPDATE users SET username = lower(username) WHERE username <> lower(username);
ALTER TABLE users ADD CONSTRAINT users_username_lower CHECK (username = lower(username));

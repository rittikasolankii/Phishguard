-- Generated from app/models.py (SQLite). The app creates these tables itself.

CREATE TABLE domain_lists (
	id INTEGER NOT NULL, 
	domain VARCHAR(255) NOT NULL, 
	list_type VARCHAR(8) NOT NULL, 
	reason VARCHAR(255) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_list_type CHECK (list_type IN ('block', 'allow'))
);

CREATE UNIQUE INDEX ix_domain_lists_domain ON domain_lists (domain);

CREATE TABLE users (
	id INTEGER NOT NULL, 
	phone_hash VARCHAR(64) NOT NULL, 
	first_seen DATETIME NOT NULL, 
	last_seen DATETIME NOT NULL, 
	scan_count INTEGER NOT NULL, 
	PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_users_phone_hash ON users (phone_hash);

CREATE TABLE reports (
	id INTEGER NOT NULL, 
	user_id INTEGER, 
	url VARCHAR(2048) NOT NULL, 
	domain VARCHAR(255) NOT NULL, 
	status VARCHAR(16) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE INDEX ix_reports_domain ON reports (domain);

CREATE INDEX ix_reports_status ON reports (status);

CREATE TABLE scans (
	id INTEGER NOT NULL, 
	user_id INTEGER, 
	source VARCHAR(16) NOT NULL, 
	verdict VARCHAR(16) NOT NULL, 
	score INTEGER NOT NULL, 
	message_flags JSON NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE INDEX ix_scans_created_at ON scans (created_at);

CREATE INDEX ix_scans_user_id ON scans (user_id);

CREATE INDEX ix_scans_verdict ON scans (verdict);

CREATE TABLE scanned_urls (
	id INTEGER NOT NULL, 
	scan_id INTEGER NOT NULL, 
	url VARCHAR(2048) NOT NULL, 
	domain VARCHAR(255) NOT NULL, 
	verdict VARCHAR(16) NOT NULL, 
	score INTEGER NOT NULL, 
	reasons JSON NOT NULL, 
	final_url VARCHAR(2048), 
	PRIMARY KEY (id), 
	FOREIGN KEY(scan_id) REFERENCES scans (id)
);

CREATE INDEX ix_scanned_urls_domain ON scanned_urls (domain);

CREATE INDEX ix_scanned_urls_scan_id ON scanned_urls (scan_id);

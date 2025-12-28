-- ══════════════════════════════════════════════════════════════════════════════
-- DATABASE INITIALIZATION - Security and Compliance Setup
-- ══════════════════════════════════════════════════════════════════════════════
--
-- This script sets up:
-- - Audit schema and tables
-- - Row-level security policies
-- - Encryption functions
-- - Compliance-ready user management
--
-- ══════════════════════════════════════════════════════════════════════════════

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "pg_stat_statements";

-- ══════════════════════════════════════════════════════════════════════════════
-- AUDIT SCHEMA
-- ══════════════════════════════════════════════════════════════════════════════

CREATE SCHEMA IF NOT EXISTS audit;

-- Audit log table for all data changes
CREATE TABLE IF NOT EXISTS audit.data_changes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    table_name TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    record_id TEXT,
    old_data JSONB,
    new_data JSONB,
    changed_by TEXT DEFAULT current_user,
    changed_at TIMESTAMPTZ DEFAULT NOW(),
    client_ip INET,
    session_id TEXT,
    correlation_id TEXT
);

-- Index for efficient querying
CREATE INDEX idx_audit_table_name ON audit.data_changes(table_name);
CREATE INDEX idx_audit_changed_at ON audit.data_changes(changed_at);
CREATE INDEX idx_audit_changed_by ON audit.data_changes(changed_by);
CREATE INDEX idx_audit_record_id ON audit.data_changes(record_id);

-- Access audit log
CREATE TABLE IF NOT EXISTS audit.access_log (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_name TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    resource_id TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED')),
    details JSONB,
    client_ip INET,
    user_agent TEXT,
    accessed_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX idx_access_log_user ON audit.access_log(user_name);
CREATE INDEX idx_access_log_accessed_at ON audit.access_log(accessed_at);
CREATE INDEX idx_access_log_outcome ON audit.access_log(outcome);

-- ══════════════════════════════════════════════════════════════════════════════
-- AUDIT TRIGGER FUNCTION
-- ══════════════════════════════════════════════════════════════════════════════

CREATE OR REPLACE FUNCTION audit.log_changes()
RETURNS TRIGGER AS $$
DECLARE
    old_row JSONB := NULL;
    new_row JSONB := NULL;
    record_id TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        old_row := to_jsonb(OLD);
        record_id := OLD.id::TEXT;
    ELSIF TG_OP = 'UPDATE' THEN
        old_row := to_jsonb(OLD);
        new_row := to_jsonb(NEW);
        record_id := NEW.id::TEXT;
    ELSIF TG_OP = 'INSERT' THEN
        new_row := to_jsonb(NEW);
        record_id := NEW.id::TEXT;
    END IF;

    INSERT INTO audit.data_changes (
        table_name,
        operation,
        record_id,
        old_data,
        new_data,
        client_ip,
        session_id
    ) VALUES (
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        TG_OP,
        record_id,
        old_row,
        new_row,
        inet_client_addr(),
        current_setting('app.session_id', TRUE)
    );

    RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ══════════════════════════════════════════════════════════════════════════════
-- ENCRYPTION HELPER FUNCTIONS
-- ══════════════════════════════════════════════════════════════════════════════

-- Encrypt sensitive data
CREATE OR REPLACE FUNCTION encrypt_data(plain_text TEXT, key TEXT)
RETURNS TEXT AS $$
BEGIN
    RETURN encode(
        pgp_sym_encrypt(
            plain_text,
            key,
            'compress-algo=1, cipher-algo=aes256'
        ),
        'base64'
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Decrypt sensitive data
CREATE OR REPLACE FUNCTION decrypt_data(encrypted_text TEXT, key TEXT)
RETURNS TEXT AS $$
BEGIN
    RETURN pgp_sym_decrypt(
        decode(encrypted_text, 'base64'),
        key
    );
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Hash function for PHI/PII masking
CREATE OR REPLACE FUNCTION hash_identifier(identifier TEXT)
RETURNS TEXT AS $$
BEGIN
    RETURN encode(digest(identifier || current_setting('app.salt', TRUE), 'sha256'), 'hex');
END;
$$ LANGUAGE plpgsql IMMUTABLE SECURITY DEFINER;

-- ══════════════════════════════════════════════════════════════════════════════
-- APPLICATION SCHEMA
-- ══════════════════════════════════════════════════════════════════════════════

CREATE SCHEMA IF NOT EXISTS app;

-- Users table with security features
CREATE TABLE IF NOT EXISTS app.users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username TEXT UNIQUE NOT NULL,
    email_encrypted TEXT NOT NULL,  -- Encrypted email for PHI compliance
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin', 'auditor')),
    mfa_enabled BOOLEAN DEFAULT FALSE,
    mfa_secret_encrypted TEXT,
    failed_login_attempts INTEGER DEFAULT 0,
    locked_until TIMESTAMPTZ,
    password_changed_at TIMESTAMPTZ DEFAULT NOW(),
    last_login_at TIMESTAMPTZ,
    last_login_ip INET,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    created_by TEXT DEFAULT current_user,
    is_active BOOLEAN DEFAULT TRUE
);

-- Enable row-level security
ALTER TABLE app.users ENABLE ROW LEVEL SECURITY;

-- Policy: Users can only see their own data (except admins)
CREATE POLICY users_select_policy ON app.users
    FOR SELECT
    USING (
        current_user = 'app_admin' 
        OR current_user = 'app_auditor'
        OR id = current_setting('app.current_user_id', TRUE)::UUID
    );

-- Policy: Only admins can insert
CREATE POLICY users_insert_policy ON app.users
    FOR INSERT
    WITH CHECK (current_user IN ('app_admin', 'app_service'));

-- Policy: Users can update only their own data
CREATE POLICY users_update_policy ON app.users
    FOR UPDATE
    USING (
        current_user = 'app_admin'
        OR id = current_setting('app.current_user_id', TRUE)::UUID
    );

-- Add audit trigger to users table
CREATE TRIGGER users_audit_trigger
    AFTER INSERT OR UPDATE OR DELETE ON app.users
    FOR EACH ROW EXECUTE FUNCTION audit.log_changes();

-- ══════════════════════════════════════════════════════════════════════════════
-- SESSION MANAGEMENT
-- ══════════════════════════════════════════════════════════════════════════════

CREATE TABLE IF NOT EXISTS app.sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES app.users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_activity TIMESTAMPTZ DEFAULT NOW(),
    ip_address INET,
    user_agent TEXT,
    is_valid BOOLEAN DEFAULT TRUE
);

CREATE INDEX idx_sessions_user_id ON app.sessions(user_id);
CREATE INDEX idx_sessions_expires ON app.sessions(expires_at);

-- ══════════════════════════════════════════════════════════════════════════════
-- COMPLIANCE REPORTING VIEWS
-- ══════════════════════════════════════════════════════════════════════════════

-- View for audit reporting (for compliance auditors)
CREATE OR REPLACE VIEW audit.compliance_report AS
SELECT 
    dc.changed_at::DATE as audit_date,
    dc.table_name,
    dc.operation,
    dc.changed_by,
    COUNT(*) as change_count
FROM audit.data_changes dc
GROUP BY dc.changed_at::DATE, dc.table_name, dc.operation, dc.changed_by
ORDER BY dc.changed_at::DATE DESC;

-- View for access patterns (for security monitoring)
CREATE OR REPLACE VIEW audit.access_patterns AS
SELECT 
    al.accessed_at::DATE as access_date,
    al.user_name,
    al.action,
    al.outcome,
    COUNT(*) as access_count
FROM audit.access_log al
GROUP BY al.accessed_at::DATE, al.user_name, al.action, al.outcome
ORDER BY al.accessed_at::DATE DESC;

-- ══════════════════════════════════════════════════════════════════════════════
-- GRANT PERMISSIONS
-- ══════════════════════════════════════════════════════════════════════════════

-- Grant usage on schemas
GRANT USAGE ON SCHEMA app TO PUBLIC;
GRANT USAGE ON SCHEMA audit TO PUBLIC;

-- Revoke direct access to audit tables (only through views)
REVOKE ALL ON audit.data_changes FROM PUBLIC;
REVOKE ALL ON audit.access_log FROM PUBLIC;

-- Grant select on compliance views to auditors
-- (Create roles in production environment)

COMMENT ON SCHEMA audit IS 'Audit logging schema for HIPAA/SOC 2 compliance';
COMMENT ON SCHEMA app IS 'Application data schema with row-level security';
COMMENT ON TABLE audit.data_changes IS 'Audit trail for all data modifications (7-year retention required)';
COMMENT ON TABLE audit.access_log IS 'Access audit log for compliance reporting';


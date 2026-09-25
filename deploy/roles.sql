-- Run after `agentguard-core init` as the schema owner in PostgreSQL.
-- Provision LOGIN credentials separately through your secret manager.
CREATE ROLE agentguard_api NOLOGIN;
CREATE ROLE agentguard_worker NOLOGIN;
CREATE ROLE agentguard_gateway NOLOGIN;
CREATE ROLE agentguard_dispatch NOLOGIN;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO agentguard_api, agentguard_worker, agentguard_gateway, agentguard_dispatch;

GRANT SELECT ON projects, members, tokens, policies, artifacts, scans, reports, inventory_nodes, inventory_edges, approvals, audit, audit_state TO agentguard_api;
GRANT INSERT ON projects, members, policies, artifacts, scans, audit TO agentguard_api;
GRANT UPDATE (policy_version) ON projects TO agentguard_api;
GRANT UPDATE (role) ON members TO agentguard_api;
GRANT UPDATE (status, reviewer) ON approvals TO agentguard_api;
GRANT UPDATE ON audit_state TO agentguard_api;

GRANT SELECT ON scans, policies, artifacts, audit_state TO agentguard_worker;
GRANT INSERT ON reports, inventory_nodes, inventory_edges, audit TO agentguard_worker;
GRANT UPDATE (status, lease_until, error, static_result, dispatched_at) ON scans TO agentguard_worker;
GRANT UPDATE ON audit_state TO agentguard_worker;

GRANT SELECT ON projects, members, tokens, policies, approvals, budgets, audit_state TO agentguard_gateway;
GRANT INSERT ON approvals, budgets, audit TO agentguard_gateway;
GRANT UPDATE (status) ON approvals TO agentguard_gateway;
GRANT UPDATE ON budgets, audit_state TO agentguard_gateway;

GRANT SELECT ON scans, audit_state TO agentguard_dispatch;
GRANT UPDATE (dispatched_at, status, lease_until, error) ON scans TO agentguard_dispatch;
GRANT INSERT ON audit TO agentguard_dispatch;
GRANT UPDATE ON audit_state TO agentguard_dispatch;

-- No process role can UPDATE/DELETE evidence, reports, policies or audit records.
-- Retention runs as a separate archival administrator after exporting a signed checkpoint.

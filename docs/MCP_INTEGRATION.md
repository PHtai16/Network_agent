# MCP Integration Guide - Network Engineer Agent (NEA)

Tai lieu nay huong dan ket noi cac External AI Clients (**Antigravity**, **Claude Code**, **Codex**, **AI-Village**) toi `MCP Server` cua NEA o Layer 2, dong thoi lam ro ranh gioi voi `MCP Client Adapter` o Layer 4.

## 1. Phan biet Layer 2 MCP Server vs Layer 4 MCP Client Adapter

- **Layer 2 (`apps/mcp_server/server.py`)**: Chinh thuc phoi bay **9 nhom tool NEA** (`nea_list_projects` den `nea_submit_learning_candidate`, cung `nea_list_vendor_docs` va `nea_get_vendor_config_reference`) va bo **Field MCP tools V2** (`nea_upsert_device`, `nea_list_com_ports`, `nea_run_show`, `nea_ssh_jump_show`, `nea_get_running_config`, `nea_triage_device`, `nea_backup_config`, `nea_list_backups`, `nea_diff_configs`, `nea_stage_config`, `nea_apply_staged_config`, `nea_stage_batch_plan`, `nea_execute_batch_plan`, `nea_rollback_or_guide`, `nea_export_report`, `nea_search_vendor_docs`, `nea_save_field_note`) qua JSON-RPC 2.0 `stdio`. Moi loi goi di qua `MCPSecurityGuard` va `AppContainer` Application Services. **Khong bao gio** co shell tu do hay tu phe duyet L2/L3.
- **Layer 4 (`integrations/mcp_client/adapter.py`)**: Dung khi ban than NEA dong vai client goi mot MCP Server ben ngoai cho tac vu thu thap du lieu chi-doc. Neu server ngoai tat, timeout hoac loi schema, NEA tu dong quay ve internal Wave 1 `Device Driver`.

## 2. Quy tac bao mat bat buoc

1. **Chan lenh shell / raw CLI / bypass approval**: Cac ten tool nhu `shell`, `exec`, `powershell`, `bash`, `raw_command`, `self_approve`, `bypass_approval`, `read_secret`, `dump_vault` bi tu choi voi ma loi JSON-RPC `-32003` va ghi nhan trong Audit Log.
2. **Isolation `stdout` tren Windows**: `apps.mcp_server.server` chi ghi JSON-RPC frame (UTF-8, ket thuc bang `\n`) len `stdout`; toan bo log khoi dong, SQLite/Alembic va diagnostics di sang `stderr` va `.runtime/logs/nea.log`.
3. **Khong luu secrets trong file cau hinh MCP**: Chi truyen duong dan Python `.venv` va bien moi truong `NEA_RUNTIME_DIR` (khong nhung mat khau thiet bi hay API key that).

## 3. Cau hinh cho tung AI Client

Thay `<REPO_ROOT>` bang duong dan thu muc kho ma nguon tren may Windows cua ban (vi du `C:\\DoCho\\Agent_Network`).

### Antigravity

Them vao cau hinh `mcp_config.json` cua Antigravity:

```json
{
  "mcpServers": {
    "nea": {
      "command": "<REPO_ROOT>\\.venv\\Scripts\\python.exe",
      "args": ["-m", "apps.mcp_server.server"],
      "env": {
        "NEA_RUNTIME_DIR": "<REPO_ROOT>\\.runtime",
        "PYTHONUNBUFFERED": "1"
      }
    }
  }
}
```

### Claude Code

Them qua CLI hoac `.mcp.json` tai thu muc project:

```json
{
  "mcpServers": {
    "nea": {
      "type": "stdio",
      "command": "<REPO_ROOT>\\.venv\\Scripts\\python.exe",
      "args": ["-m", "apps.mcp_server.server"],
      "env": {
        "NEA_RUNTIME_DIR": "<REPO_ROOT>\\.runtime"
      }
    }
  }
}
```

### Codex CLI

Them vao `~/.codex/config.toml`:

```toml
[mcp_servers.nea]
command = "<REPO_ROOT>\\.venv\\Scripts\\python.exe"
args = ["-m", "apps.mcp_server.server"]

[mcp_servers.nea.env]
NEA_RUNTIME_DIR = "<REPO_ROOT>\\.runtime"
PYTHONUNBUFFERED = "1"
```

### AI-Village / Agent Framework tuy bien

Khoi tao subprocess `stdio` toi `<REPO_ROOT>\.venv\Scripts\python.exe -m apps.mcp_server.server`, gui khung JSON-RPC 2.0 `initialize`, `notifications/initialized`, sau do `tools/list` va `tools/call`.

## 4. Xu ly su co thuong gap

- **Client bao loi JSON parse**: Kiem tra khong chay module khac ghi ra `stdout`. Luon goi `python -m apps.mcp_server.server` thay vi import thu cong `AppContainer` co console logging ra stdout.
- **Loi `-32003` khi goi `nea_execute_deployment`**: Binh thuong khi `primary_approval_id` chua o trang thai `APPROVED` do con nguoi duyet tren GUI Approvals Center hoac diff config da thay doi sau khi duyet.
- **Database bi khoa (SQLite busy)**: Dam bao khong chay dong thoi hai migration song song tren cung mot tep `.db`; khi test song song hay dat `NEA_RUNTIME_DIR` va `NEA_DATABASE_URL` rieng cho tung tien trinh.

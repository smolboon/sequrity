#!/usr/bin/env python3
"""Seen-to-fail tests: each check must fail on one planted defect.

Rule fixtures are inert pattern-shaped samples. Nothing here is executed as a
program, and secret-shaped tokens are assembled so this file does not contain
a contiguous high-signal secret.

The planted pre-commit sample is a finding, so the hook exits 1. A clean
file exits 0. Exit 2 is inconclusive and exit 3 is a usage error; this
hook test does not exercise those two.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import sequrity_cli as cli  # noqa: E402
import validate_sequrity  # noqa: E402

_GATE_FILES = (
    "sequrity.md",
    "sequrity-lite.md",
    "scripts/sequrity_cli.py",
    "scripts/validate_sequrity.py",
    "action.yml",
    ".pre-commit-hooks.yaml",
    ".github/workflows/validate-playbook.yml",
    "LICENSE",
)


def _write(base: Path, rel: str, content: str) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _copy_gate(dest: Path) -> None:
    for rel in _GATE_FILES:
        src = ROOT / rel
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def _replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"{old!r} not found in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


class TestSuiteSelfProfile(unittest.TestCase):
    def test_profile_of_this_repo_has_no_narrative_signals(self) -> None:
        profile = cli.scan_repo(ROOT)
        self.assertEqual(profile["signals"], {})
        self.assertIn(".github/workflows/validate-playbook.yml", profile["workflows"])
        self.assertIn("3.6", profile["all_modules"])
        self.assertIn("3.1", profile["all_modules"])

    def test_target_readme_and_action_still_profile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "README.md", "fastapi service for patients\n")
            _write(repo, "action.yml", "r = subprocess.run([sys.executable, 'tool'])\n")
            profile = cli.scan_repo(repo)
            self.assertIn("python_web", profile["signals"])
            self.assertIn("exec_file_ssrf", profile["signals"])

    def test_suite_checkout_skips_self_describing_prose_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "sequrity.md", "# suite\n")
            _write(repo, "scripts/sequrity_cli.py", "# cli\n")
            _write(repo, "README.md", "fastapi hipaa stripe celery laravel graphql\n")
            _write(repo, "docs/note.md", "pinecone websocket\n")
            _write(repo, "action.yml", "subprocess.run(['x'])\n")
            _write(repo, ".pre-commit-hooks.yaml", "id: sequrity-scan\n")
            _write(repo, ".gitignore", ".security-ledger.json\n")
            _write(repo, "app.py", "from fastapi import FastAPI\n")
            profile = cli.scan_repo(repo)
            self.assertEqual(profile["signals"].get("python_web"), 1)
            self.assertNotIn("healthcare_hipaa", profile["signals"])
            self.assertNotIn("payments_fintech", profile["signals"])
            self.assertNotIn("rag_vector", profile["signals"])
            self.assertNotIn("exec_file_ssrf", profile["signals"])

    def test_static_scan_still_reads_suite_readme(self) -> None:
        """Profile skips narrative prose. The static pre-scan must not."""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "sequrity.md", "# suite\n")
            _write(repo, "scripts/sequrity_cli.py", "# cli\n")
            _write(repo, "README.md", 'token = "' + _aws_sample() + '"\n')
            res = cli.run_static_scan(repo, only_rules={"SEQ-SEC-001"})
            self.assertEqual([f["file"] for f in res["findings"]], ["README.md"])


class TestValidatorPlantedDefects(unittest.TestCase):
    def _expect(self, mutate, fragment: str) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _copy_gate(root)
            mutate(root)
            errors = validate_sequrity.run_checks(root)
            if not any(fragment in err for err in errors):
                self.fail("missing {0!r} in:\n{1}".format(fragment, "\n".join(errors[:40])))

    def test_clean_tree_passes(self) -> None:
        self.assertEqual(validate_sequrity.run_checks(ROOT), [])

    def test_planted_odd_fence_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            doc = root / "sequrity.md"
            doc.write_text(doc.read_text(encoding="utf-8") + "\n```\n", encoding="utf-8")

        self._expect(mutate, "Unbalanced fenced code block")

    def test_planted_broken_anchor_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(
                root / "sequrity.md",
                "](#part-0-60-second-quickstart--spoon-fed-llm-prompts)",
                "](#part-0-missing-anchor-planted)",
            )

        self._expect(mutate, "broken internal anchor #part-0-missing-anchor-planted")

    def test_planted_stale_coordinate_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            text = (root / "sequrity.md").read_text(encoding="utf-8")
            token = None
            for line in text.splitlines():
                if "(#part-0-" in line and " KB" in line:
                    match = re.search(r"`L\d+\u2013L\d+`", line)
                    token = match.group(0) if match else None
                    break
            if token is None:
                raise AssertionError("Part 0 slicing range not found")
            _replace_once(root / "sequrity.md", token, "`L99999\u2013L99999`")

        self._expect(mutate, "stale line coordinate")

    def test_planted_bad_json_block_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(
                root / "sequrity.md",
                '"confirmed": [{ "id": "SEC-001"',
                '"confirmed": [',
            )

        self._expect(mutate, "json syntax error")

    def test_planted_rg_self_hit_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            doc = root / "sequrity.md"
            # A single-file rg invocation omits the path, so the self-hit check
            # never sees `sequrity.md:`. Searching `.` prints the filename.
            doc.write_text(
                doc.read_text(encoding="utf-8") + "\n```bash\nrg -n sequrity .\n```\n",
                encoding="utf-8",
            )

        self._expect(mutate, "rg self-hit on sequrity.md")

    def test_planted_missing_slice_helper_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(root / "sequrity.md", "sequrity_slice() {", "sequrity_slice_disabled() {")

        self._expect(mutate, "sequrity_slice() helper definition not found")

    def test_planted_secret_regex_miss_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(root / "sequrity.md", "(AKIA|ASIA)[0-9A-Z]{16}", "(XXXX|ASIA)[0-9A-Z]{16}")

        self._expect(mutate, "combined rg regex missed synthetic positive 'aws_akia'")

    def test_planted_lite_over_budget_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            lite = root / "sequrity-lite.md"
            lite.write_text(lite.read_text(encoding="utf-8") + ("x" * 70_000), encoding="utf-8")

        self._expect(mutate, "exceeds compact budget")

    def test_planted_workflow_missing_permissions_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            wf = root / ".github" / "workflows" / "validate-playbook.yml"
            _replace_once(wf, "permissions: {}", "permissions:\n  contents: read")

        self._expect(mutate, "missing top-level `permissions: {}`")

    def test_planted_unpinned_action_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            doc = root / "sequrity.md"
            doc.write_text(doc.read_text(encoding="utf-8") + "\nuses: actions/checkout@v4\n", encoding="utf-8")

        self._expect(mutate, "Unpinned GitHub Actions tags found")

    def test_planted_vendor_term_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(
                root / "sequrity.md",
                "### 10.3 Attribution",
                "Planted vendor term claude in the operational body.\n\n### 10.3 Attribution",
            )

        self._expect(mutate, "vendor/LLM lock-in term")

    def test_planted_dangling_section_ref_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            doc = root / "sequrity.md"
            doc.write_text(
                doc.read_text(encoding="utf-8") + "\nSee §8.99 for a planted dangling section reference.\n",
                encoding="utf-8",
            )

        self._expect(mutate, "dangling §8.99")

    def test_planted_unrouted_module_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            doc = root / "sequrity.md"
            doc.write_text(
                doc.read_text(encoding="utf-8") + "\n### 5.99 Planted Unrouted Module\n\nNot routed.\n",
                encoding="utf-8",
            )

        self._expect(mutate, "unreachable security module(s): ['5.99']")

    def test_planted_self_scan_finding_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _write(root, "planted_sink.py", "pickle" + ".loads(blob)\n")

        self._expect(mutate, "self-scan reported")

    def test_planted_rule_maps_to_unknown_module_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(root / "sequrity.md", "### 5.2 ", "### 5.29 ")

        self._expect(mutate, "rule SEQ-PY-001 maps to unknown module §5.2")

    def test_planted_action_shell_interpolation_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(root / "action.yml", "      run: |\n", "      run: |\n        echo ${{ inputs.path }}\n")

        self._expect(mutate, "unsafe ${{ }} interpolation inside run: block")

    def test_planted_check_20_defects_are_caught(self) -> None:
        _, modules = cli.parse_playbook_sections(ROOT / "sequrity.md")
        clean_errs: list[str] = []
        count = validate_sequrity.verify_framework_defaults_and_findings_validator(modules, clean_errs)
        self.assertEqual(clean_errs, [])
        self.assertGreaterEqual(count, 20)

        bad_mod_errs: list[str] = []
        validate_sequrity.verify_framework_defaults_and_findings_validator(
            modules,
            bad_mod_errs,
            framework_defaults=[{"name": "Planted", "module": "99.99", "files": ["a.conf"], "defaults": ["d"]}],
        )
        self.assertTrue(any("unknown sequrity.md module §99.99" in e for e in bad_mod_errs), bad_mod_errs)

        bad_val_errs: list[str] = []
        validate_sequrity.verify_framework_defaults_and_findings_validator(
            modules,
            bad_val_errs,
            findings_validator=lambda _data: [],
        )
        self.assertTrue(any("failed to reject" in e for e in bad_val_errs), bad_val_errs)

    def test_planted_missing_freshness_stamp_is_caught(self) -> None:
        def mutate(root: Path) -> None:
            _replace_once(
                root / "sequrity.md",
                "> **Verified As Of:** `2026-11` — statutory deadlines",
                "> Statutory deadlines",
            )

        self._expect(mutate, "Check 21: §9A.0 missing explicit")


def _aws_sample() -> str:
    return "AKIA" + "0123456789ABCDEF"


# Inert samples. Each match is a single pattern the rule looks for.
# None of these strings is a working program.
_RULE_FIXTURES: dict[str, tuple[str, str, str, str]] = {
    "SEQ-SEC-001": (
        "config.txt",
        'token = "' + _aws_sample() + '"\n',
        "config.txt",
        'token = "EXAMPLE"\n',
    ),
    "SEQ-BAAS-001": (
        ".env.local",
        "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE=placeholder\n",
        ".env.local",
        "SUPABASE_SERVICE_ROLE=placeholder\n",
    ),
    "SEQ-BAAS-002": (
        "firestore.rules",
        "allow read, write: if true;\n",
        "firestore.rules",
        "allow read, write: if request.auth != null;\n",
    ),
    "SEQ-BAAS-003": (
        "lambda.yml",
        "AuthType: NONE\n",
        "lambda.yml",
        "AuthType: AWS_IAM\n",
    ),
    "SEQ-AI-001": (
        "agent.py",
        "tool = PythonREPLTool()\n",
        "agent.py",
        "allow_dangerous_code = False\n",
    ),
    "SEQ-AI-002": (
        "client.ts",
        "dangerouslyAllowBrowser: true\n",
        "client.ts",
        "dangerouslyAllowBrowser: false\n",
    ),
    "SEQ-WEB3-001": (
        "Vault.sol",
        "require(tx.origin == owner);\n",
        "Vault.sol",
        "require(msg.sender == owner);\n",
    ),
    "SEQ-GO-001": (
        "client.go",
        "InsecureSkipVerify: true\n",
        "client.go",
        "InsecureSkipVerify: false\n",
    ),
    "SEQ-PY-001": (
        "app.py",
        "subprocess.run(cmd, shell=True)\n",
        "app.py",
        "subprocess.run(cmd, shell=False)\n",
    ),
    "SEQ-PY-002": (
        "load.py",
        "pickle.loads(blob)\n",
        "load.py",
        "yaml.load(stream, Loader=yaml.SafeLoader)\n",
    ),
    "SEQ-PY-003": (
        "settings.py",
        'ALLOWED_HOSTS = ["*"]\n',
        "settings.py",
        'ALLOWED_HOSTS = ["app.example.com"]\n',
    ),
    "SEQ-JS-001": (
        "view.tsx",
        "el.innerHTML = name\n",
        "view.tsx",
        "el.textContent = name\n",
    ),
    "SEQ-EL-001": (
        "win.js",
        "nodeIntegration: true\n",
        "win.js",
        "nodeIntegration: false\n",
    ),
    "SEQ-JWT-001": (
        "auth.py",
        "jwt.decode(token, verify=False)\n",
        "auth.py",
        'jwt.decode(token, algorithms=["HS256"])\n',
    ),
    "SEQ-SQL-001": (
        "db.ts",
        "db.$queryRawUnsafe(q)\n",
        "db.ts",
        "db.$queryRaw(q)\n",
    ),
    "SEQ-K8S-001": (
        "pod.yaml",
        "privileged: true\n",
        "pod.yaml",
        "privileged: false\n",
    ),
    "SEQ-DB-001": (
        "redis.conf",
        "protected-mode no\n",
        "redis.conf",
        "protected-mode yes\n",
    ),
    "SEQ-IAC-001": (
        "main.tf",
        'http_tokens = "optional"\n',
        "main.tf",
        'http_tokens = "required"\n',
    ),
    "SEQ-IAC-002": (
        "sg.tf",
        'cidr_blocks = ["0.0.0.0/0"]\n',
        "sg.tf",
        'cidr_blocks = ["10.1.2.0/24"]\n',
    ),
    "SEQ-CI-001": (
        ".github/workflows/bad.yml",
        "name: planted\n"
        "on: pull_request_target\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
        "        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n",
        ".github/workflows/ok.yml",
        "name: clean\n"
        "on: pull_request\n"
        "permissions: {}\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
        "        with:\n"
        "          ref: ${{ github.sha }}\n",
    ),
    "SEQ-CI-002": (
        ".github/workflows/bad.yml",
        "name: planted\non: push\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
        ".github/workflows/ok.yml",
        "name: clean\non: push\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
    ),
    "SEQ-CI-003": (
        ".github/workflows/bad.yml",
        "name: planted\n"
        "on: pull_request\n"
        "permissions: {}\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo \"${{ github.event.pull_request.title }}\"\n",
        ".github/workflows/ok.yml",
        "name: clean\n"
        "on: pull_request\n"
        "permissions: {}\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - env:\n"
        "          TITLE: ${{ github.event.pull_request.title }}\n"
        "        run: echo \"$TITLE\"\n",
    ),
    "SEQ-CI-004": (
        ".github/workflows/bad.yml",
        "name: planted\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        ".github/workflows/ok.yml",
        "name: clean\non: push\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    ),
    "SEQ-CI-005": (
        ".github/workflows/bad.yml",
        "name: planted\n"
        "on: pull_request\n"
        "permissions: {}\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: write env\n"
        "        env:\n"
        "          TITLE: ${{ github.event.pull_request.title }}\n"
        "        run: echo \"TITLE=$TITLE\" >> \"$GITHUB_ENV\"\n",
        ".github/workflows/ok.yml",
        "name: clean\n"
        "on: pull_request\n"
        "permissions: {}\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: write safe\n"
        "        run: echo \"ok=true\" >> \"$GITHUB_OUTPUT\"\n",
    ),
    "SEQ-PROXY-001": (
        "envoy.yaml",
        "failure_mode_allow: true\n",
        "envoy.yaml",
        "failure_mode_allow: false\n",
    ),
    "SEQ-PROXY-002": (
        "Caddyfile",
        "{\n  auto_https off\n}\n",
        "Caddyfile",
        "{\n  admin localhost:2019\n}\n",
    ),
    "SEQ-CF-001": (
        "worker.ts",
        "event.passThroughOnException();\n",
        "worker.ts",
        "return new Response('ok');\n",
    ),
    "SEQ-CF-002": (
        "_redirects",
        "/go/* :splat 302\n",
        "_redirects",
        "/old https://example.com/new 301\n",
    ),
    "SEQ-EXP-001": (
        "server.js",
        "app.set('trust proxy', true);\n",
        "server.js",
        "app.set('trust proxy', 1);\n",
    ),
    "SEQ-PY-004": (
        "settings.py",
        "SESSION_SERIALIZER = 'django.contrib.sessions.serializers.PickleSerializer'\n",
        "settings.py",
        "SESSION_SERIALIZER = 'django.contrib.sessions.serializers.JSONSerializer'\n",
    ),
    "SEQ-TLS-001": (
        "client.py",
        "requests.get('https://api.example.com', verify=False)\n",
        "client.py",
        "requests.get('https://api.example.com', verify=True)\n",
    ),
    "SEQ-AUTH-002": (
        "settings.py",
        'SECRET_KEY = "changeme"\n',
        "settings.py",
        'SECRET_KEY = os.environ["SECRET_KEY"]\n',
    ),
    "SEQ-K8S-002": (
        "pod.yaml",
        "allowPrivilegeEscalation: true\n",
        "pod.yaml",
        "capabilities:\n  drop:\n    - ALL\nallowPrivilegeEscalation: false\n",
    ),
    "SEQ-NEXT-001": (
        "next.config.mjs",
        "export default { images: { dangerouslyAllowSVG: true } };\n",
        "next.config.mjs",
        "export default { images: { dangerouslyAllowSVG: true, contentSecurityPolicy: \"default-src 'self'; script-src 'none'; sandbox;\" } };\n",
    ),
    "SEQ-MEM-001": (
        "parser.c",
        "strcpy(dst, src);\n",
        "parser.c",
        'snprintf(dst, sizeof(dst), "%s", src);\n',
    ),
    "SEQ-MOB-001": (
        "AndroidManifest.xml",
        '<application android:allowBackup="true" />\n',
        "AndroidManifest.xml",
        '<application android:allowBackup="false" />\n',
    ),
    "SEQ-FRAME-001": (
        "superset_config.py",
        'GUEST_TOKEN_JWT_SECRET = "test-guest-secret-change-me"\n',
        "superset_config.py",
        'GUEST_TOKEN_JWT_SECRET = os.environ["GUEST_SECRET"]\n',
    ),
    "SEQ-AUTH-001": (
        "SecurityConfig.java",
        "http.csrf(c -> c.disable());\n",
        "SecurityConfig.java",
        "http.csrf(Customizer.withDefaults());\n",
    ),
    "SEQ-CORS-001": (
        "api.py",
        "allow_origins=['*']\nallow_credentials=True\n",
        "api.py",
        'allow_origins=["https://app.example.com"]\nallow_credentials=True\n',
    ),
    "SEQ-DOCKER-001": (
        "Dockerfile",
        "FROM python:3.12-slim\nCMD [\"python3\", \"app.py\"]\n",
        "Dockerfile",
        "FROM python:3.12-slim\nUSER 10001\nCMD [\"python3\", \"app.py\"]\n",
    ),
    "SEQ-PY-005": (
        "calc.py",
        "result = eval(user_expr)\n",
        "calc.py",
        "import ast\nresult = ast.literal_eval(user_expr)\n",
    ),
    "SEQ-JS-002": (
        "run.ts",
        "const out = new Function('x', body);\n",
        "run.ts",
        "import { execFile } from 'child_process';\nexecFile('ls', [dir]);\n",
    ),
    "SEQ-GRAPHQL-001": (
        "graphql.ts",
        "const srv = new ApolloServer({ typeDefs, introspection: true });\n",
        "graphql.ts",
        "const srv = new ApolloServer({ typeDefs, introspection: process.env.NODE_ENV !== 'production' ? true : false });\n",
    ),
    "SEQ-IAC-003": (
        "storage.tf",
        'resource "aws_db_instance" "db" {\n  storage_encrypted = false\n}\n',
        "storage.tf",
        'resource "aws_db_instance" "db" {\n  storage_encrypted = true\n}\n',
    ),
    "SEQ-OAUTH-001": (
        "auth.py",
        "SESSION_COOKIE_HTTPONLY = False\n",
        "auth.py",
        "SESSION_COOKIE_HTTPONLY = True\n",
    ),
    "SEQ-MCP-001": (
        "mcp_server.py",
        'mcp.run(host="0.0.0.0", port=8000)\n',
        "mcp_server.py",
        'mcp.run(host="127.0.0.1", port=8000)\n',
    ),
    "SEQ-SUPPLY-001": (
        "requirements.txt",
        "--extra-index-url https://pypi.internal.example/simple\nrequests==2.32.3\n",
        "requirements.txt",
        "--require-hashes\n--extra-index-url https://pypi.internal.example/simple\nrequests==2.32.3 --hash=sha256:abc\n",
    ),
    "SEQ-SQL-002": (
        "repo.py",
        'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
        "repo.py",
        'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n',
    ),
    "SEQ-XML-001": (
        "parse.py",
        "parser = etree.XMLParser(resolve_entities=True)\n",
        "parse.py",
        "parser = etree.XMLParser(resolve_entities=False, no_network=True)\n",
    ),
    "SEQ-WEB3-002": (
        "Vault.sol",
        "contract Vault {\n  function initialize(address admin) external {\n    owner = admin;\n  }\n}\n",
        "Vault.sol",
        "contract Vault {\n  function initialize(address admin) external initializer {\n    owner = admin;\n  }\n}\n",
    ),
}


class TestScanRuleFixtures(unittest.TestCase):
    def test_every_catalog_rule_has_a_matching_and_nonmatching_fixture(self) -> None:
        catalog = cli.get_all_rule_catalog()
        self.assertEqual(set(_RULE_FIXTURES), set(catalog))
        self.assertEqual(len(catalog), 50)

    def test_matching_fixture_hits_and_nonmatching_fixture_does_not(self) -> None:
        for rule_id, (match_path, match, safe_path, safe) in _RULE_FIXTURES.items():
            with self.subTest(rule=rule_id, kind="match"):
                with tempfile.TemporaryDirectory() as td:
                    repo = Path(td)
                    _write(repo, match_path, match)
                    res = cli.run_static_scan(repo, only_rules={rule_id})
                    hits = [f for f in res["findings"] if f["rule_id"] == rule_id]
                    self.assertTrue(hits, match)
                    self.assertEqual(hits[0]["file"], match_path)
            with self.subTest(rule=rule_id, kind="safe"):
                with tempfile.TemporaryDirectory() as td:
                    repo = Path(td)
                    _write(repo, safe_path, safe)
                    res = cli.run_static_scan(repo, only_rules={rule_id})
                    hits = [f for f in res["findings"] if f["rule_id"] == rule_id]
                    self.assertEqual(hits, [])


class TestLocalPreCommitHook(unittest.TestCase):
    def test_config_is_local_and_planted_sample_fails_the_hook_command(self) -> None:
        cfg_path = ROOT / ".pre-commit-config.yaml"
        text = cfg_path.read_text(encoding="utf-8")
        obj, err = validate_sequrity.load_yaml_obj(text)
        self.assertIsNone(err, err)
        self.assertIsInstance(obj, dict)
        repo = obj["repos"][0]
        self.assertEqual(repo["repo"], "local")
        hook = repo["hooks"][0]
        self.assertEqual(hook["id"], "sequrity-scan")
        self.assertEqual(hook["language"], "system")
        entry = hook["entry"]
        self.assertIn("scripts/sequrity_cli.py", entry)
        self.assertIn("--fail-on P0", entry)
        self.assertIn("--files", entry)
        self.assertNotIn("https://", text)

        with tempfile.TemporaryDirectory() as td:
            tree = Path(td)
            scripts = tree / "scripts"
            scripts.mkdir()
            shutil.copy2(ROOT / "scripts" / "sequrity_cli.py", scripts / "sequrity_cli.py")
            _write(tree, "sample.py", "pickle" + ".loads(blob)\n")
            _write(tree, "clean.py", "print('ok')\n")
            bad = subprocess.run(
                entry.split() + ["sample.py"],
                cwd=tree,
                capture_output=True,
                text=True,
            )
            # Four-state contract: a finding at or above --fail-on exits 1.
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            good = subprocess.run(
                entry.split() + ["clean.py"],
                cwd=tree,
                capture_output=True,
                text=True,
            )
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""
vibeguard - Vibe-Coded Python Security Linter

Detects security antipatterns commonly introduced by AI code generation.
AI has predictable failure modes that traditional linters don't catch.

Zero dependencies - uses only Python stdlib.
"""

import argparse
import ast
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

__version__ = "0.1.0"

# Severity levels
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
INFO = "INFO"


@dataclass
class Finding:
    """A security finding."""
    file: str
    line: int
    col: int
    rule: str
    severity: str
    message: str
    code_snippet: str = ""
    suggestion: str = ""


@dataclass
class ScanResult:
    """Results from scanning a file."""
    file: str
    findings: list[Finding] = field(default_factory=list)
    error: Optional[str] = None


class VibeGuardVisitor(ast.NodeVisitor):
    """AST visitor that detects AI-typical security antipatterns."""
    
    def __init__(self, source_lines: list[str], filename: str):
        self.source_lines = source_lines
        self.filename = filename
        self.findings: list[Finding] = []
        self.imports: dict[str, str] = {}  # alias -> module
        self.from_imports: dict[str, tuple[str, str]] = {}  # name -> (module, original)
        
    def get_code_snippet(self, node: ast.AST) -> str:
        """Get the source code for a node."""
        if hasattr(node, 'lineno') and node.lineno <= len(self.source_lines):
            return self.source_lines[node.lineno - 1].strip()
        return ""
    
    def add_finding(self, node: ast.AST, rule: str, severity: str, message: str, suggestion: str = ""):
        """Add a finding."""
        self.findings.append(Finding(
            file=self.filename,
            line=getattr(node, 'lineno', 0),
            col=getattr(node, 'col_offset', 0),
            rule=rule,
            severity=severity,
            message=message,
            code_snippet=self.get_code_snippet(node),
            suggestion=suggestion,
        ))
    
    def visit_Import(self, node: ast.Import):
        """Track imports."""
        for alias in node.names:
            name = alias.asname or alias.name
            self.imports[name] = alias.name
        self.generic_visit(node)
    
    def visit_ImportFrom(self, node: ast.ImportFrom):
        """Track from imports."""
        module = node.module or ""
        for alias in node.names:
            name = alias.asname or alias.name
            self.from_imports[name] = (module, alias.name)
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call):
        """Check function calls for security issues."""
        func_name = self._get_call_name(node)
        
        # VG01: MD5/SHA1 for password hashing
        if func_name in ('hashlib.md5', 'hashlib.sha1', 'md5', 'sha1'):
            # Check if this looks like password hashing
            if self._in_password_context(node):
                self.add_finding(
                    node, "VG01", CRITICAL,
                    f"Using {func_name} for password hashing - use bcrypt, argon2, or scrypt instead",
                    "Replace with: from passlib.hash import argon2; argon2.hash(password)"
                )
        
        # VG02: ECB mode in encryption
        if 'AES' in func_name or 'DES' in func_name or 'Blowfish' in func_name:
            for kw in node.keywords:
                if kw.arg == 'mode' and isinstance(kw.value, ast.Attribute):
                    if 'ECB' in ast.unparse(kw.value):
                        self.add_finding(
                            node, "VG02", HIGH,
                            "ECB mode is insecure - use CBC, GCM, or CTR mode instead",
                            "Use MODE_GCM or MODE_CBC with proper IV"
                        )
        
        # VG03: Weak random for security
        if func_name in ('random.random', 'random.randint', 'random.choice', 'random.randrange'):
            if self._in_security_context(node):
                self.add_finding(
                    node, "VG03", HIGH,
                    "Using weak random for security-sensitive operation",
                    "Use secrets.token_bytes(), secrets.token_hex(), or secrets.choice()"
                )
        
        # VG05: eval/exec on potentially untrusted input
        if func_name in ('eval', 'exec', 'compile'):
            self.add_finding(
                node, "VG05", CRITICAL,
                f"{func_name}() can execute arbitrary code - avoid if possible",
                "Use ast.literal_eval() for data parsing, or avoid dynamic code execution"
            )
        
        # VG06: SQL string formatting (injection risk)
        if func_name in ('execute', 'executemany', 'cursor.execute'):
            if node.args:
                arg = node.args[0]
                if isinstance(arg, ast.JoinedStr):  # f-string
                    self.add_finding(
                        node, "VG06", CRITICAL,
                        "SQL query using f-string - SQL injection vulnerability",
                        "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id = ?', (id,))"
                    )
                elif isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add)):
                    self.add_finding(
                        node, "VG06", CRITICAL,
                        "SQL query using string formatting - SQL injection vulnerability",
                        "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id = ?', (id,))"
                    )
                elif isinstance(arg, ast.Call) and self._get_call_name(arg) in ('format', 'str.format'):
                    self.add_finding(
                        node, "VG06", CRITICAL,
                        "SQL query using .format() - SQL injection vulnerability",
                        "Use parameterized queries: cursor.execute('SELECT * FROM t WHERE id = ?', (id,))"
                    )
        
        # VG07: shell=True with subprocess
        if func_name in ('subprocess.run', 'subprocess.call', 'subprocess.Popen', 'os.system', 'os.popen'):
            for kw in node.keywords:
                if kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.add_finding(
                        node, "VG07", HIGH,
                        "shell=True with subprocess - command injection risk",
                        "Use shell=False with a list of arguments: subprocess.run(['cmd', 'arg1'])"
                    )
            if func_name in ('os.system', 'os.popen'):
                self.add_finding(
                    node, "VG07", HIGH,
                    f"{func_name}() uses shell by default - command injection risk",
                    "Use subprocess.run() with shell=False instead"
                )
        
        # VG08: pickle.loads on untrusted data
        if func_name in ('pickle.loads', 'pickle.load', 'cPickle.loads', 'cPickle.load',
                         'marshal.loads', 'marshal.load', 'shelve.open'):
            self.add_finding(
                node, "VG08", CRITICAL,
                f"{func_name}() can execute arbitrary code during deserialization",
                "Use JSON or other safe serialization formats for untrusted data"
            )
        
        # VG09: Hardcoded JWT secrets
        if func_name in ('jwt.encode', 'jwt.decode', 'PyJWT.encode'):
            for arg in node.args[1:] + [kw.value for kw in node.keywords if kw.arg in ('key', 'secret')]:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if len(arg.value) > 5:  # Likely a hardcoded secret
                        self.add_finding(
                            node, "VG09", CRITICAL,
                            "Hardcoded JWT secret key",
                            "Load secret from environment variable: os.environ['JWT_SECRET']"
                        )
        
        # VG12: CORS allow all origins
        if 'CORS' in func_name or func_name == 'add_cors':
            for kw in node.keywords:
                if kw.arg in ('origins', 'allow_origins', 'resources'):
                    if isinstance(kw.value, ast.Constant) and kw.value.value == '*':
                        self.add_finding(
                            node, "VG12", MEDIUM,
                            "CORS allows all origins (*) - may expose API to unauthorized access",
                            "Specify allowed origins explicitly: origins=['https://trusted.com']"
                        )
                    elif isinstance(kw.value, ast.List):
                        for elt in kw.value.elts:
                            if isinstance(elt, ast.Constant) and elt.value == '*':
                                self.add_finding(
                                    node, "VG12", MEDIUM,
                                    "CORS allows all origins (*)",
                                    "Specify allowed origins explicitly"
                                )
        
        # VG14: Sensitive data in URL/query params
        if func_name in ('requests.get', 'requests.post', 'httpx.get', 'httpx.post', 'aiohttp.get'):
            for kw in node.keywords:
                if kw.arg == 'params':
                    param_str = ast.unparse(kw.value).lower()
                    sensitive = ['password', 'token', 'secret', 'api_key', 'apikey', 'auth']
                    if any(s in param_str for s in sensitive):
                        self.add_finding(
                            node, "VG14", HIGH,
                            "Sensitive data in URL query parameters - visible in logs and history",
                            "Send sensitive data in request body or headers instead"
                        )
        
        # VG15: Debug mode in production
        if func_name in ('app.run', 'Flask.run', 'flask.run'):
            for kw in node.keywords:
                if kw.arg == 'debug' and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.add_finding(
                        node, "VG15", HIGH,
                        "Flask debug mode enabled - exposes debugger and reloader in production",
                        "Set debug=False or use environment variable: debug=os.environ.get('DEBUG', False)"
                    )
        
        # VG16: LLM output used without sanitization
        if func_name in ('openai.ChatCompletion.create', 'openai.chat.completions.create',
                         'anthropic.messages.create', 'client.chat.completions.create',
                         'client.messages.create'):
            # Flag for review - check parent context for dangerous uses
            self.add_finding(
                node, "VG16", INFO,
                "LLM API call - ensure response is sanitized before use in eval/exec/SQL/HTML",
                "Validate and sanitize LLM output before using in security-sensitive contexts"
            )
        
        # VG17: yaml.load without Loader
        if func_name in ('yaml.load', 'yaml.unsafe_load'):
            safe_loader = False
            for kw in node.keywords:
                if kw.arg == 'Loader':
                    loader_str = ast.unparse(kw.value)
                    if 'Safe' in loader_str:
                        safe_loader = True
            if not safe_loader and func_name == 'yaml.load':
                self.add_finding(
                    node, "VG17", CRITICAL,
                    "yaml.load() without SafeLoader can execute arbitrary code",
                    "Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)"
                )
            if func_name == 'yaml.unsafe_load':
                self.add_finding(
                    node, "VG17", CRITICAL,
                    "yaml.unsafe_load() can execute arbitrary code",
                    "Use yaml.safe_load() instead"
                )
        
        # VG18: Dangerous use of LLM response
        # Check if response from LLM call is used in dangerous ways
        # (This is a simplified check - full taint analysis would be better)
        
        self.generic_visit(node)
    
    def visit_Assign(self, node: ast.Assign):
        """Check assignments for security issues."""
        # VG04: Hardcoded IVs/salts/nonces
        if node.targets:
            target_name = ""
            if isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id.lower()
            elif isinstance(node.targets[0], ast.Attribute):
                target_name = node.targets[0].attr.lower()
            
            if any(x in target_name for x in ['iv', 'nonce', 'salt']) and not 'size' in target_name:
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)):
                    self.add_finding(
                        node, "VG04", HIGH,
                        f"Hardcoded {target_name} - should be randomly generated for each operation",
                        "Use os.urandom(16) or secrets.token_bytes(16)"
                    )
        
        # VG09: Hardcoded secrets in common variable names
        if node.targets:
            target_name = ""
            if isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id.lower()
            
            secret_names = ['secret', 'secret_key', 'api_key', 'apikey', 'password', 'passwd',
                          'private_key', 'token', 'auth_token', 'jwt_secret', 'encryption_key']
            if target_name in secret_names:
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    if len(node.value.value) > 5:  # Probably a real secret
                        self.add_finding(
                            node, "VG09", CRITICAL,
                            f"Hardcoded secret in '{target_name}'",
                            "Load from environment variable: os.environ.get('SECRET_KEY')"
                        )
        
        self.generic_visit(node)
    
    def visit_Compare(self, node: ast.Compare):
        """Check comparisons for security issues."""
        # VG10: Non-constant-time password/token comparison
        if isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left_name = self._get_name(node.left).lower()
            for comparator in node.comparators:
                right_name = self._get_name(comparator).lower()
                sensitive = ['password', 'token', 'secret', 'hash', 'digest', 'signature', 'mac', 'hmac']
                if any(s in left_name or s in right_name for s in sensitive):
                    self.add_finding(
                        node, "VG10", HIGH,
                        "String comparison of sensitive value - timing attack vulnerability",
                        "Use hmac.compare_digest() or secrets.compare_digest() for constant-time comparison"
                    )
        
        self.generic_visit(node)
    
    def visit_Subscript(self, node: ast.Subscript):
        """Check subscript access for issues."""
        # Check for direct os.environ access without .get() for secrets
        if isinstance(node.value, ast.Attribute):
            if ast.unparse(node.value) == 'os.environ':
                if isinstance(node.slice, ast.Constant):
                    key = node.slice.value.lower()
                    if any(s in key for s in ['password', 'secret', 'key', 'token']):
                        # This is fine - using env vars is good!
                        pass
        
        self.generic_visit(node)
    
    def _get_call_name(self, node: ast.Call) -> str:
        """Get the full name of a function call."""
        if isinstance(node.func, ast.Name):
            name = node.func.id
            # Resolve imports
            if name in self.from_imports:
                module, original = self.from_imports[name]
                return f"{module}.{original}" if module else original
            return name
        elif isinstance(node.func, ast.Attribute):
            return ast.unparse(node.func)
        return ""
    
    def _get_name(self, node: ast.AST) -> str:
        """Get a name from various node types."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            return node.attr
        elif isinstance(node, ast.Subscript):
            return self._get_name(node.value)
        return ""
    
    def _in_password_context(self, node: ast.AST) -> bool:
        """Check if we're in a password-related context."""
        # Simple heuristic: check if 'password' appears nearby in source
        if hasattr(node, 'lineno'):
            start = max(0, node.lineno - 3)
            end = min(len(self.source_lines), node.lineno + 3)
            context = ' '.join(self.source_lines[start:end]).lower()
            return 'password' in context or 'passwd' in context or 'credential' in context
        return False
    
    def _in_security_context(self, node: ast.AST) -> bool:
        """Check if we're in a security-sensitive context."""
        if hasattr(node, 'lineno'):
            start = max(0, node.lineno - 3)
            end = min(len(self.source_lines), node.lineno + 3)
            context = ' '.join(self.source_lines[start:end]).lower()
            security_terms = ['token', 'secret', 'key', 'password', 'auth', 'session', 'nonce', 'salt', 'iv']
            return any(term in context for term in security_terms)
        return False


def scan_file(filepath: Path) -> ScanResult:
    """Scan a single Python file."""
    try:
        source = filepath.read_text(encoding="utf-8")
        source_lines = source.splitlines()
        tree = ast.parse(source, filename=str(filepath))
        
        visitor = VibeGuardVisitor(source_lines, str(filepath))
        visitor.visit(tree)
        
        return ScanResult(file=str(filepath), findings=visitor.findings)
    except SyntaxError as e:
        return ScanResult(file=str(filepath), error=f"Syntax error: {e}")
    except Exception as e:
        return ScanResult(file=str(filepath), error=f"Error: {e}")


def scan_directory(dirpath: Path, exclude: list[str] = None) -> list[ScanResult]:
    """Scan all Python files in a directory."""
    results = []
    exclude = exclude or []
    
    for filepath in dirpath.rglob("*.py"):
        # Skip excluded paths
        rel_path = str(filepath.relative_to(dirpath))
        if any(excl in rel_path for excl in exclude):
            continue
        # Skip common non-source directories
        if any(part.startswith('.') or part in ('venv', 'env', '__pycache__', 'node_modules', '.git')
               for part in filepath.parts):
            continue
        
        results.append(scan_file(filepath))
    
    return results


def calculate_score(findings: list[Finding]) -> int:
    """Calculate security score (0-100, 100 is perfect)."""
    if not findings:
        return 100
    
    severity_weights = {
        CRITICAL: 25,
        HIGH: 15,
        MEDIUM: 8,
        LOW: 3,
        INFO: 0,
    }
    
    penalty = sum(severity_weights.get(f.severity, 0) for f in findings)
    return max(0, 100 - penalty)


def grade_from_score(score: int) -> str:
    """Convert score to letter grade."""
    if score >= 90:
        return "A"
    elif score >= 75:
        return "B"
    elif score >= 60:
        return "C"
    elif score >= 40:
        return "D"
    else:
        return "F"


def format_output(results: list[ScanResult], output_format: str, verbose: bool = False) -> str:
    """Format scan results."""
    all_findings = [f for r in results for f in r.findings]
    errors = [r for r in results if r.error]
    
    if output_format == "json":
        return json.dumps({
            "files_scanned": len(results),
            "total_findings": len(all_findings),
            "score": calculate_score(all_findings),
            "grade": grade_from_score(calculate_score(all_findings)),
            "findings_by_severity": {
                sev: len([f for f in all_findings if f.severity == sev])
                for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]
            },
            "findings": [
                {
                    "file": f.file,
                    "line": f.line,
                    "col": f.col,
                    "rule": f.rule,
                    "severity": f.severity,
                    "message": f.message,
                    "code_snippet": f.code_snippet,
                    "suggestion": f.suggestion,
                }
                for f in sorted(all_findings, key=lambda x: (x.file, x.line))
            ],
            "errors": [{"file": r.file, "error": r.error} for r in errors],
        }, indent=2)
    
    # Text output
    lines = []
    lines.append("=" * 70)
    lines.append("vibeguard - Vibe-Coded Python Security Linter")
    lines.append("=" * 70)
    lines.append(f"Files scanned: {len(results)}")
    lines.append(f"Total findings: {len(all_findings)}")
    
    score = calculate_score(all_findings)
    grade = grade_from_score(score)
    lines.append(f"Security Score: {score}/100 (Grade: {grade})")
    lines.append("")
    
    # Severity counts
    sev_counts = {sev: len([f for f in all_findings if f.severity == sev])
                  for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]}
    lines.append("Findings by severity:")
    for sev, count in sev_counts.items():
        if count > 0:
            lines.append(f"  {sev}: {count}")
    lines.append("")
    
    # Findings by file
    findings_by_file: dict[str, list[Finding]] = {}
    for f in all_findings:
        findings_by_file.setdefault(f.file, []).append(f)
    
    for filepath, findings in sorted(findings_by_file.items()):
        lines.append("-" * 70)
        lines.append(f"📄 {filepath}")
        lines.append("")
        
        for f in sorted(findings, key=lambda x: x.line):
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}.get(f.severity, "⚪")
            lines.append(f"  {icon} Line {f.line}: [{f.rule}] {f.severity}")
            lines.append(f"     {f.message}")
            if verbose and f.code_snippet:
                lines.append(f"     Code: {f.code_snippet}")
            if f.suggestion:
                lines.append(f"     Fix: {f.suggestion}")
            lines.append("")
    
    # Errors
    if errors:
        lines.append("-" * 70)
        lines.append("⚠️ Errors:")
        for r in errors:
            lines.append(f"  {r.file}: {r.error}")
        lines.append("")
    
    # Summary
    lines.append("=" * 70)
    if grade in ("D", "F"):
        lines.append("⚠️  Security issues found - review and fix before deployment!")
    elif grade == "C":
        lines.append("⚠️  Some security concerns - consider reviewing flagged code")
    else:
        lines.append("✅ Looking good! Continue following security best practices.")
    
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Vibe-Coded Python Security Linter - catches AI-typical security mistakes",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  vibeguard app.py
  vibeguard src/
  vibeguard . --format json
  vibeguard . --check --min-score 75
  vibeguard . --ignore VG16 --ignore VG03
        """,
    )
    parser.add_argument("path", nargs="?", default=".", help="File or directory to scan")
    parser.add_argument("--format", "-f", choices=["text", "json"], default="text", help="Output format")
    parser.add_argument("--check", action="store_true", help="Exit with code 1 if score below threshold")
    parser.add_argument("--min-score", type=int, default=60, help="Minimum score for --check (default: 60)")
    parser.add_argument("--ignore", "-i", action="append", default=[], help="Rules to ignore (can repeat)")
    parser.add_argument("--exclude", "-e", action="append", default=[], help="Paths to exclude (can repeat)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show code snippets")
    parser.add_argument("--version", "-V", action="version", version=f"vibeguard {__version__}")
    
    args = parser.parse_args()
    
    path = Path(args.path)
    
    if not path.exists():
        print(f"Error: Path not found: {args.path}", file=sys.stderr)
        sys.exit(1)
    
    # Scan
    if path.is_file():
        results = [scan_file(path)]
    else:
        results = scan_directory(path, exclude=args.exclude)
    
    if not results:
        print("No Python files found to scan.", file=sys.stderr)
        sys.exit(0)
    
    # Filter ignored rules
    if args.ignore:
        for result in results:
            result.findings = [f for f in result.findings if f.rule not in args.ignore]
    
    # Output
    print(format_output(results, args.format, verbose=args.verbose))
    
    # Check mode
    if args.check:
        all_findings = [f for r in results for f in r.findings]
        score = calculate_score(all_findings)
        if score < args.min_score:
            sys.exit(1)


if __name__ == "__main__":
    main()

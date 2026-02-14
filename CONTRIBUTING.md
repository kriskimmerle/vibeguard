# Contributing to vibeguard

Thank you for your interest in contributing to vibeguard! This document provides guidelines and instructions for contributing.

## Project Mission

vibeguard is a zero-dependency Python security linter focused on catching security antipatterns that AI code generators commonly introduce. We prioritize:

- **Precision over recall** - minimize false positives
- **Zero dependencies** - uses only Python stdlib
- **Actionable findings** - clear fixes, not just warnings
- **AI-specific patterns** - focus on what AI gets wrong

## Development Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/kriskimmerle/vibeguard.git
   cd vibeguard
   ```

2. **Install development dependencies**
   ```bash
   pip install pytest ruff
   ```

3. **Run tests**
   ```bash
   python -m pytest test_vibeguard.py -v
   ```

4. **Lint the code**
   ```bash
   ruff check vibeguard.py test_vibeguard.py
   ```

## Adding New Detection Rules

To add a new security check:

1. **Identify the pattern**
   - What specific antipattern does AI introduce?
   - Is this pattern already covered by other tools (Bandit, Semgrep)?
   - Does it produce false positives?

2. **Choose a rule ID**
   - Use the next available VG## number
   - Update the README.md table with the new rule

3. **Implement the check**
   - Add a method to `VibeGuardVisitor` class in `vibeguard.py`
   - Use AST visiting methods (`visit_Call`, `visit_Assign`, etc.)
   - Provide clear error messages and fix suggestions

4. **Write tests**
   - Add test cases to `test_vibeguard.py`
   - Test both positive (should detect) and negative (should not detect) cases
   - Include edge cases

5. **Update documentation**
   - Add the rule to README.md detection rules table
   - Include severity, description, and example

### Example Rule Implementation

```python
def visit_Call(self, node: ast.Call):
    """Check function calls for security issues."""
    func_name = self._get_call_name(node)
    
    # VG99: Example dangerous pattern
    if func_name == 'dangerous_function':
        self.add_finding(
            node, "VG99", CRITICAL,
            "Using dangerous_function() - use safe_alternative() instead",
            "Replace with: safe_alternative()"
        )
    
    self.generic_visit(node)
```

### Example Test Case

```python
def test_vg99_dangerous_function():
    """Test VG99: Dangerous function detection."""
    code = '''
import dangerous_lib

dangerous_lib.dangerous_function("user_input")
'''
    result = scan_code(code, "test.py")
    assert len(result.findings) == 1
    assert result.findings[0].rule == "VG99"
    assert result.findings[0].severity == CRITICAL
```

## Code Style

- **Follow PEP 8** - use `ruff` for linting
- **Type hints** - use modern type hints (e.g., `list[str]` not `List[str]`)
- **Comments** - explain *why*, not *what*
- **Docstrings** - required for public methods

## Testing Guidelines

- **Test coverage** - aim for >90% coverage of new code
- **Test both cases** - positive (should detect) and negative (shouldn't)
- **Edge cases** - test boundary conditions
- **Real-world code** - use realistic examples, not toy code

Run tests:
```bash
python -m pytest test_vibeguard.py -v
```

## Commit Guidelines

- **Clear messages** - describe what and why
- **One logical change per commit**
- **Reference issues** - use "Fixes #123" in commit messages

Example:
```
Add VG99: Detect dangerous_function() usage

AI commonly suggests dangerous_function() without understanding
the security implications. This check catches that pattern and
suggests safe_alternative() instead.

Fixes #123
```

## Pull Request Process

1. **Fork the repository** and create a feature branch
   ```bash
   git checkout -b feature/add-vg99-rule
   ```

2. **Make your changes**
   - Implement the feature or fix
   - Write tests
   - Update documentation

3. **Test locally**
   ```bash
   python -m pytest test_vibeguard.py -v
   ruff check vibeguard.py test_vibeguard.py
   ```

4. **Submit a pull request**
   - Describe the change and motivation
   - Reference any related issues
   - Include example code that triggers the rule

5. **Respond to feedback**
   - Address review comments
   - Update tests or documentation as needed

## What to Contribute

### High-priority contributions
- **New detection rules** for AI-typical security mistakes
- **False positive fixes** - improve precision
- **Performance improvements** - faster scanning
- **Documentation** - better examples, guides

### Medium-priority
- **IDE integrations** - VS Code, PyCharm plugins
- **CI/CD examples** - GitHub Actions, GitLab CI, etc.
- **Test cases** - more edge cases, real-world examples

### Not currently needed
- External dependencies (keep it zero-dependency)
- Rewrites or major refactors (focus on incremental improvements)
- Style-only changes (functional improvements preferred)

## Questions or Ideas?

- **Open an issue** on GitHub for discussion
- **Check existing issues** to avoid duplicates
- **Search closed PRs** - your idea may have been discussed before

## Code of Conduct

Be respectful, inclusive, and constructive. We're all here to build better tools.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for helping make vibeguard better! 🛡️

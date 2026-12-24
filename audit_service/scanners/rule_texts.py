"""Fixed texts for each rule (PRD A6, A7). Written by hand, never generated from a project."""

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleText:
    name: str
    category: str
    severity: str
    confidence: str
    impact: str
    fix: str


_SECRET_IMPACT = "Anyone who can read this file can use the secret to reach the service or data it protects."
_SECRET_FIX = ("Replace this secret with a new one at the service that issued it, because the old one may have been "
               "copied. Keep the new one in an environment variable or a secret store, not in the project.")
_CORS_FIX = "List only the website addresses that need access, for example your own front end."

RULES = {
    # Secrets
    "secret-private-key": RuleText(
        "Private key in the project", "secrets", "Critical", "High", _SECRET_IMPACT, _SECRET_FIX),
    "secret-known-key": RuleText(
        "Access key in the project", "secrets", "Critical", "High", _SECRET_IMPACT, _SECRET_FIX),
    "secret-connection-string": RuleText(
        "Password in a connection address", "secrets", "High", "Medium", _SECRET_IMPACT, _SECRET_FIX),
    "secret-assignment": RuleText(
        "Possible secret written in the code", "secrets", "High", "Medium", _SECRET_IMPACT, _SECRET_FIX),
    "secret-config-value": RuleText(
        "Possible secret in a configuration file", "secrets", "High", "Medium", _SECRET_IMPACT,
        "Do not publish this file or add it to Git. If it was shared, replace the secret with a new one at the "
        "service that issued it."),
    # Unsafe HTML
    "html-dom-write": RuleText(
        "Page content built from a value", "html", "High", "Medium",
        "If the value can come from a user, an attacker can run their own script in your visitors' browsers (XSS).",
        "Use textContent for plain text. If you need HTML, clean the value with a sanitizer such as DOMPurify first."),
    "html-react-dangerous": RuleText(
        "dangerouslySetInnerHTML with a value", "html", "High", "Medium",
        "React does not escape this value. If it can come from a user, an attacker can run their own script in your "
        "visitors' browsers (XSS).",
        "Render the value as normal text in JSX. If you need HTML, clean it with a sanitizer such as DOMPurify first."),
    "html-inline-script": RuleText(
        "Page content built from a value in an inline script", "html", "High", "Low",
        "If the value can come from a user, an attacker can run their own script in your visitors' browsers (XSS).",
        "Use textContent for plain text. If you need HTML, clean the value with a sanitizer such as DOMPurify first."),
    # Dynamic execution
    "exec-js-eval": RuleText(
        "Code run from a value", "execution", "High", "Medium",
        "If the value can come from a user, an attacker can run their own code in your app.",
        "Remove eval and new Function. Use JSON.parse for data, or a fixed list of allowed actions."),
    "exec-js-string-timer": RuleText(
        "Timer that runs text as code", "execution", "Low", "High",
        "Text given to a timer is run as code, like eval.",
        "Give the timer a function instead of text: setTimeout(() => cleanup(), 1000)."),
    "exec-py-eval": RuleText(
        "Code run from a value", "execution", "High", "Medium",
        "If the value can come from a user, an attacker can run their own code on your server.",
        "Remove eval and exec. Use json.loads or ast.literal_eval for data, or a fixed list of allowed actions."),
    "exec-py-shell": RuleText(
        "Shell command built from a value", "execution", "High", "Medium",
        "If the value can come from a user, an attacker can run their own commands on your server.",
        "Pass the command as a list, without shell=True: subprocess.run([\"ping\", \"-c\", \"1\", host])."),
    # SQL
    "sql-js-string-build": RuleText(
        "SQL query built from strings", "sql", "High", "Medium",
        "If a part can come from a user, an attacker can read, change or delete data (SQL injection).",
        "Use placeholders and pass the values separately: db.query(\"... WHERE id = ?\", [id])."),
    "sql-py-string-build": RuleText(
        "SQL query built from strings", "sql", "High", "Medium",
        "If a part can come from a user, an attacker can read, change or delete data (SQL injection).",
        "Use placeholders and pass the values separately: cursor.execute(\"... WHERE id = ?\", (id,))."),
    # CORS
    "cors-js-any-origin": RuleText(
        "Any website can read this API (CORS)", "cors", "Medium", "Medium",
        "Every website can read the answers of this API. This is only right for fully public data.", _CORS_FIX),
    "cors-js-reflected-origin": RuleText(
        "Every website is accepted as trusted (CORS)", "cors", "High", "Medium",
        "The server accepts any website that asks. With cookies allowed, another website can read a logged-in "
        "user's data.", _CORS_FIX),
    "cors-py-any-origin": RuleText(
        "Any website can read this API (CORS)", "cors", "Medium", "Medium",
        "Every website can read the answers of this API. This is only right for fully public data.", _CORS_FIX),
    "cors-py-any-origin-credentials": RuleText(
        "Any website is allowed, with cookies (CORS)", "cors", "High", "Medium",
        "Another website may be able to read a logged-in user's data.", _CORS_FIX),
    # Debug
    "debug-python-app": RuleText(
        "Debug mode is on", "debug", "High", "Medium",
        "Error pages can show code and settings to visitors. Flask's debugger can also let them run code.",
        "Turn debug off in the published version, for example by reading it from an environment variable."),
    "debug-django-setting": RuleText(
        "Django DEBUG is on", "debug", "Medium", "Medium",
        "Error pages show code, settings and queries to visitors.",
        "Set DEBUG = False in the published version, for example by reading it from an environment variable."),
    "debug-env-flag": RuleText(
        "Debug flag is on in an environment file", "debug", "Medium", "Low",
        "If this file is used in the published version, error pages can show code and settings to visitors.",
        "Turn the flag off in the published version."),
    # Security headers
    "headers-express-none": RuleText(
        "No security headers visible in this file", "headers", "Low", "Low",
        "Security headers help browsers limit attacks such as XSS and clickjacking. They may be set somewhere this "
        "scan cannot see, such as another file, a proxy or your hosting.",
        "If they are not set elsewhere, add the helmet package: app.use(helmet())."),
    "headers-django-off": RuleText(
        "Django protection is turned off", "headers", "Medium", "Medium",
        "This setting turns off a browser protection for cookies or connections.",
        "Set it to True in the published version, which should use HTTPS."),
    # Authorization
    "auth-express-route": RuleText(
        "No login check visible for this route", "authorization", "Medium", "Low",
        "If there is really no check, anyone can call this route. The check may be in another file, which this scan "
        "cannot see.",
        "Make sure this route checks who the user is and what they may do, for example with a login middleware."),
    "auth-python-route": RuleText(
        "No login check visible for this route", "authorization", "Medium", "Low",
        "If there is really no check, anyone can call this route. The check may be in another file, which this scan "
        "cannot see.",
        "Make sure this route checks who the user is and what they may do, for example with @login_required or "
        "Depends."),
    # Dependencies
    "npm-vulnerable-dependency": RuleText(
        "npm package with known vulnerabilities", "dependencies", "Medium", "High",
        "This version has published security problems. Whether your app is affected depends on how it uses the package.",
        "Read the advisories, then update to a version that fixes them and test your app."),
    "pip-vulnerable-dependency": RuleText(
        "Python package with known vulnerabilities", "dependencies", "Medium", "High",
        "This version has published security problems. Whether your app is affected depends on how it uses the package.",
        "Read the advisories, then update to a version that fixes them and test your app."),
}

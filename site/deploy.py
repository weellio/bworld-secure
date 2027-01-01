"""Upload the security tools website to https://security.bworldtools.com over FTPS.

Reads the sign-in from .env in the repository root (never committed):
  securebworldFTP_Site, securebworldFTP_Username, securebworldFTP_Password
The FTP account is jailed: the login folder is the web root.

  python site/deploy.py --list          show what is on the server, change nothing
  python site/deploy.py --stage <dir>   copy the site to a local folder, for a preview
  python site/deploy.py                 upload the site

Upload only. It never deletes a file on the server.
To add a tool: make site/<tool>/index.html, add it to PAGES, add a row to the list in
site/index.html and a line to sitemap.xml.
"""
import ftplib, os, shutil, ssl, sys

SITE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SITE)
URL = 'https://security.bworldtools.com'

# (local file, path on the website)
PAGES = [
    ('site/index.html', 'index.html'),
    ('site/404.html', '404.html'),
    ('site/site.css', 'site.css'),
    ('site/robots.txt', 'robots.txt'),
    ('site/sitemap.xml', 'sitemap.xml'),
    ('site/bworld-secure/index.html', 'bworld-secure/index.html'),
    ('site/netfence/index.html', 'netfence/index.html'),
]
# Pictures come from the tool itself, so the website never shows an old copy.
IMAGES = [
    ('web/logo.png', 'img/logo.png'),
    ('web/favicon.png', 'img/favicon.png'),
    ('docs/img/vulnerabilities.png', 'bworld-secure/img/vulnerabilities.png'),
    ('docs/img/cve.png', 'bworld-secure/img/cve.png'),
    ('docs/img/devices.png', 'bworld-secure/img/devices.png'),
    ('docs/img/report.png', 'bworld-secure/img/report.png'),
    ('docs/img/ai-runbook.png', 'bworld-secure/img/ai-runbook.png'),
    ('docs/img/plan-slides.png', 'bworld-secure/img/plan-slides.png'),
    ('docs/img/ai-company.png', 'bworld-secure/img/ai-company.png'),
    ('docs/img/ai-models.png', 'bworld-secure/img/ai-models.png'),
    ('docs/img/settings.png', 'bworld-secure/img/settings.png'),
    ('docs/img/roles-admin.png', 'bworld-secure/img/roles-admin.png'),
    ('docs/img/roles-viewer.png', 'bworld-secure/img/roles-viewer.png'),
    ('docs/img/why-listed.png', 'bworld-secure/img/why-listed.png'),
    ('docs/img/accepted-risk.png', 'bworld-secure/img/accepted-risk.png'),
    ('docs/img/evidence-cve.png', 'bworld-secure/img/evidence-cve.png'),
    ('docs/img/evidence-month.png', 'bworld-secure/img/evidence-month.png'),
    ('docs/img/custom-checks.png', 'bworld-secure/img/custom-checks.png'),
    ('docs/img/custom-checks-editor.png', 'bworld-secure/img/custom-checks-editor.png'),
    ('docs/img/custom-checks-teams.png', 'bworld-secure/img/custom-checks-teams.png'),
    ('docs/img/fix-first.png', 'bworld-secure/img/fix-first.png'),
    ('docs/img/end-of-support.png', 'bworld-secure/img/end-of-support.png'),
    ('docs/img/alerts.png', 'bworld-secure/img/alerts.png'),
    ('docs/img/code.png', 'bworld-secure/img/code.png'),
    ('docs/img/coverage.png', 'bworld-secure/img/coverage.png'),
    ('docs/img/help.png', 'bworld-secure/img/help.png'),
    ('docs/img/live-check.png', 'bworld-secure/img/live-check.png'),
    ('docs/img/products.png', 'bworld-secure/img/products.png'),
    ('docs/img/api.png', 'bworld-secure/img/api.png'),
    ('docs/img/possible.png', 'bworld-secure/img/possible.png'),
    ('docs/img/wmi-health.png', 'bworld-secure/img/wmi-health.png'),
    # NetFence lives in another repository, so its pictures are kept here.
    ('site/netfence/img/logo.png', 'netfence/img/logo.png'),
    ('site/netfence/img/globe.png', 'netfence/img/globe.png'),
    ('site/netfence/img/site.png', 'netfence/img/site.png'),
    ('site/netfence/img/security.png', 'netfence/img/security.png'),
    ('site/netfence/img/alerts.png', 'netfence/img/alerts.png'),
    ('site/netfence/img/rules.png', 'netfence/img/rules.png'),
]
LAST = [('site/dot-htaccess.txt', '.htaccess')]


def env():
    vals = {}
    with open(os.path.join(ROOT, '.env'), encoding='utf-8-sig') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def connect(cfg):
    host = cfg['securebworldFTP_Site']
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    # The host serves its shared *.hstgr.io certificate on every customer FTP name, so the
    # name never matches. The CA chain is still checked, and that exact name is required.
    ctx.check_hostname = False
    ftp = ftplib.FTP_TLS(host, timeout=30, context=ctx)
    ftp.auth()
    sans = [v for k, v in ftp.sock.getpeercert().get('subjectAltName', ()) if k == 'DNS']
    if '*.hstgr.io' not in sans and host not in sans:
        raise SystemExit('Unexpected FTP certificate %s. The password was not sent.' % sans)
    ftp.login(cfg['securebworldFTP_Username'], cfg['securebworldFTP_Password'])
    ftp.prot_p()
    return ftp


def walk(ftp, path='', depth=0):
    for name in sorted(ftp.nlst(path) if path else ftp.nlst()):
        base = name.rsplit('/', 1)[-1]
        if base in ('.', '..'):
            continue
        full = (path + '/' + base) if path else base
        print('  ' + '  ' * depth + base)
        if '.' not in base and depth < 3:
            try:
                walk(ftp, full, depth + 1)
            except ftplib.error_perm:
                pass


def main():
    files = PAGES + IMAGES + LAST
    missing = [l for l, _ in files if not os.path.isfile(os.path.join(ROOT, l))]
    if missing:
        raise SystemExit('Missing files: ' + ', '.join(missing))
    if '--stage' in sys.argv:
        out = sys.argv[sys.argv.index('--stage') + 1]
        for local, remote in PAGES + IMAGES:
            dst = os.path.join(out, remote)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(os.path.join(ROOT, local), dst)
        print('staged %d files in %s' % (len(PAGES + IMAGES), out))
        return
    ftp = connect(env())
    print('connected over FTPS, folder =', ftp.pwd())
    if '--list' in sys.argv:
        walk(ftp)
        ftp.quit()
        return
    made = set()
    for local, remote in files:
        parts = remote.split('/')[:-1]
        for i in range(len(parts)):
            d = '/'.join(parts[:i + 1])
            if d not in made:
                try:
                    ftp.mkd(d)
                except ftplib.error_perm:
                    pass  # already there
                made.add(d)
        with open(os.path.join(ROOT, local), 'rb') as f:
            ftp.storbinary('STOR ' + remote, f)
        print('  uploaded', remote)
    ftp.quit()
    print('done:', URL)


if __name__ == '__main__':
    main()

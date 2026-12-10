# GHSA-vwcw-r26r-22cc — django CMS delegated-admin → superuser takeover

| Field | Value |
|---|---|
| **Product + version** | django CMS (`django-cms`) 5.0.9 — affected `>=3.0,<5.0.10` and `>=5.1.0,<5.1.1`; fixed in **5.0.10** / **5.1.1** |
| **CVSS 3.1** | **7.2 HIGH** — `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` |
| **CWE** | CWE-863 (Incorrect Authorization) / CWE-269 (Improper Privilege Management) |

- Advisory: <https://github.com/django-cms/django-cms/security/advisories/GHSA-vwcw-r26r-22cc> (published 2026-12-09, **7.2 HIGH**, `PR:H` = delegated staff account; no CVE id assigned)
- Fix commit: <https://github.com/django-cms/django-cms/commit/be0baa565572d82ca1290b22bb3ad5eb8129a347> — *"superuser passwords could be changed if su were registered as subordinate users"*, released in 5.0.10 / 5.1.1

## Vulnerable code (django CMS 5.0.9)

`cms/utils/permissions.py` (lines 306–307) hands every account to a user whose CMS
permission level is `ROOT_USER_LEVEL`:

```python
if user_level == ROOT_USER_LEVEL:
    return get_user_model().objects.all()       # includes superusers
```

`get_user_permission_level()` returns `ROOT_USER_LEVEL` for any user holding a
`GlobalPagePermission` with `can_change_permissions=True` — it does **not** require
`is_superuser`:

```python
has_global_perms = (
    GlobalPagePermission
    .objects
    .get_with_change_permissions(user, site.pk)
    .exists()
)
if has_global_perms:
    return ROOT_USER_LEVEL
```

`cms/admin/useradmin.py` filters the real admin changelist on that set:

```python
def get_queryset(self, request):
    queryset = super().get_queryset(request)
    site = Site.objects.get_current(request)
    user_ids = self.get_subordinates(request.user, site).values_list('pk', flat=True)
    return queryset.filter(pk__in=user_ids)
```

Consequently the superuser's `PageUser` row appears in **Users (page)**. Django's
standard admin password view (`/admin/cms/pageuser/<id>/password/`) resolves the object
and only checks `has_change_permission()`, which the delegated manager passes; the
password hash is then overwritten.

The fix (`be0baa5`) makes `get_subordinate_users()` return
`without_superusers(get_user_model().objects.all())` for non-superusers, adds
object-level `has_change_permission` / `has_delete_permission` guards, and makes
`PageUserAdmin.user_change_password()` raise `PermissionDenied` when a non-superuser
targets a superuser.

## Exploit chain

1. Attacker is an authenticated staff user (not a superuser) with the delegated
   `cms.change_pageuser` permission and a
   `GlobalPagePermission(user=attacker, can_change_permissions=True)`.
2. `get_user_permission_level()` returns `ROOT_USER_LEVEL`.
3. `get_subordinate_users()` returns **all** users, superusers included;
   `PageUserAdmin.get_queryset()` therefore lists the superuser in
   `/admin/cms/pageuser/`.
4. The attacker opens `/admin/cms/pageuser/<superuser_id>/password/` (HTTP GET), reads
   the CSRF token from the real admin form, and POSTs
   `password1=password2=HackedPass!123`.
5. Django's admin password view accepts the change because
   `has_change_permission()` is true for the delegated manager.
6. A **fresh** client logs in as the superuser with the attacker-chosen password and
   receives `200` from `/admin/`.

No superuser interaction is required. The only account-side prerequisite is that the
superuser exists as a `PageUser` row — i.e. is registered as a subordinate/page user,
exactly the advisory's *"if su were registered as subordinate users"* condition. The PoC
creates this row the same way the fix's own regression test does
(`test_page_user_admin.py::_get_superuser_page_user`).

## Preconditions (honest)

- `CMS_PERMISSION = True`.
- Attacker account: `is_staff=True`, `cms.change_pageuser` (access to **Users (page)**),
  and a `GlobalPagePermission` with `can_change_permissions=True`. This is a delegated
  user-management role, not superuser.
- Target superuser is present as a `PageUser` row in the **Users (page)** changelist
  (advisory: superuser registered as a subordinate user). Accounts created through the
  CMS page-user admin get such a row; a bare `createsuperuser` account may not.
- No superuser action or approval.

This is a privilege escalation from a delegated CMS administrator to full superuser. The
attacker must already hold a delegated staff account with
`GlobalPagePermission(can_change_permissions=True)`; the `PR:H` CVSS metric reflects that
staff/admin account, which sits below superuser. The PoC demonstrates the complete
password-overwrite and login takeover against the real package, not a theoretical queryset
difference, so severity is aligned with the GHSA's own **7.2 HIGH**
(`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`).

## Run

```bash
# vulnerable 5.0.9 (creates .venv on first run; the gate runs offline because
# the venv is pre-built)
bash run.sh

# fixed 5.0.10 differential (creates .venv-fixed on first run)
bash setup_fixed.sh
```

`run.sh` also runs the fixed differential automatically if `.venv-fixed` already exists.

## Vulnerable vs fixed

### Vulnerable — django CMS 5.0.9

```text
========================================================================
GHSA-vwcw-r26r-22cc -- django CMS 5.0.9 / Django 5.2.20
mode: VULNERABLE
========================================================================
[*] superuser root pk=1 is registered as a PageUser row
[*] Attacker: delegated staff user 'delegate' (GlobalPagePermission.can_change_permissions=True)
    HTTP login 'delegate': 302 -> /admin/ (ok)
[+] PageUser changelist lists superuser 'root' (pk=1) -- vulnerable get_subordinate_users() behaviour
[+] POST /admin/cms/pageuser/1/password/ -> 302 /admin/cms/pageuser/1/change/ (password change accepted)
[+] superuser password hash in the database was overwritten
    HTTP login 'root': 302 -> /admin/ (ok)
[+] fresh client authenticated as superuser pk=1 and GET /admin/ -> 200
TAKEOVER-CONFIRMED: delegate changed superuser password and logged in as root
EXIT=0
```

### Fixed — django CMS 5.0.10

```text
========================================================================
GHSA-vwcw-r26r-22cc -- django CMS 5.0.10 / Django 5.2.20
mode: FIXED (expect blocked)
========================================================================
[*] superuser root pk=1 is registered as a PageUser row
[*] Same attack against the fixed django-cms release
    HTTP login 'delegate': 302 -> /admin/ (ok)
[+] superuser is absent from the PageUser changelist
[+] GET  /admin/cms/pageuser/1/password/ -> 404
[+] POST /admin/cms/pageuser/1/password/ -> 404
[+] original password still valid: True; attacker password valid: False
    HTTP login 'root': 200 -> None (FAILED)
[+] fresh login with the attacker-set password is rejected
FIXED: superuser takeover blocked
EXIT=0
```

On the fixed release the superuser is hidden from the delegated manager's queryset (the
admin returns `404` to avoid leaking existence; the object-level guard would return
`403`/`PermissionDenied` if the queryset were widened again), the password hash is
untouched, and the attacker-chosen password cannot authenticate.

## Gate results

```text
$ python3 drawing_board/validate_finding.py poc/GHSA-vwcw-r26r-22cc/
VALID: GHSA-vwcw-r26r-22cc verdict=confirmed severity=high

$ python3 drawing_board/poc_gate.py poc/GHSA-vwcw-r26r-22cc/ --expect 'TAKEOVER-CONFIRMED'
VERDICT: CONFIRMED  (rc=0, 5.6s, cmd='bash run.sh')
```

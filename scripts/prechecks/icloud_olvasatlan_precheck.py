#!/usr/bin/env python3
"""preCheck az icloud-olvasatlan-körhöz (token-optimalizáció, Gyuri 2026-10-11).
Ha az iCloud INBOX-ban nincs olvasatlan levél, stdout "SKIP" (a modell-kör kimarad).
Bármilyen hiba => nincs kimenet => a kör lefut (fail-open). A jelszó a Vaultból jön, nem íródik ki."""
import imaplib, importlib.util, os
try:
    # Aláírt Vault-olvasás (kártya 8bf2b58e S2a): scripts/lib/vault_client.py, a küldő-kulccsal aláírva.
    root = '/Users/gyorgydecsi/marveen'
    os.environ['MARVEEN_ROOT'] = root
    os.environ['WEB_PORT'] = '3420'
    spec = importlib.util.spec_from_file_location('vault_client', root + '/scripts/lib/vault_client.py')
    vault_client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vault_client)
    secret = vault_client.get_secret('APPLE APP SPECIFIKUS PASS')
    M = imaplib.IMAP4_SSL('imap.mail.me.com', 993, timeout=30)
    M.login('decsi@me.com', secret)
    M.select('INBOX', readonly=True)
    typ, data = M.search(None, 'UNSEEN')
    M.logout()
    if typ == 'OK' and not (data[0] or b'').split():
        print('SKIP')
except Exception:
    pass

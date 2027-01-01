# Nasbox : 2FA, sessions, audit, fail2ban

## Déploiement (GHCR + Portainer)
Committer les fichiers, attendre la nouvelle image, puis Portainer : « Update the stack » avec « Re-pull image ».
Sauvegarder /config avant. Aucune nouvelle dépendance. Perte du téléphone : ajouter `TOTP_RESET=1` à la stack, redéployer, puis retirer la variable.

## fail2ban (sur l'hôte Debian)
Journal : `<volume config>/auth.log` (à faire tourner avec logrotate).

/etc/fail2ban/filter.d/nasbox-direct.conf
    [Definition]
    failregex = nasbox auth_failure ip=<HOST> via=direct kind=\w+$
    datepattern = ^%%Y-%%m-%%dT%%H:%%M:%%S%%z

nasbox-proxy.conf : identique avec `via=proxy`.

/etc/fail2ban/jail.d/nasbox.conf
    [nasbox-direct]
    enabled = true
    logpath = /mnt/ssd/nasbox/config/auth.log
    chain = DOCKER-USER
    maxretry = 5
    findtime = 10m
    bantime = 1h

    [nasbox-proxy]
    enabled = true
    logpath = /mnt/ssd/nasbox/config/auth.log
    maxretry = 5
    findtime = 10m
    bantime = 1h
    action = cloudflare-token[cftoken="JETON", cfzone="ZONE_ID"]

Un bannissement iptables n'a aucun effet sur les visiteurs du tunnel : il faut l'action Cloudflare.
`via=untrusted_proxy` n'est jamais banni. Tester : `fail2ban-regex auth.log /etc/fail2ban/filter.d/nasbox-proxy.conf`.

## Recette
### A. 2FA Cloudflare et /s/*
1. Application Access sur le domaine : méthode « One-time PIN », Allow pour ton adresse seule.
2. Seconde application, chemin `s/*`, politique Bypass / Everyone.
3. En 4G, navigation privée : `/` et `/api/v1/ping` demandent le code e-mail.
4. `/s/<token>` s'ouvre sans code : lire, envoyer, modifier, mot de passe du partage.
5. L'application mobile ne peut pas saisir ce code : il lui faut un service token (politique Service Auth).

### B. TRUSTED_PROXY
1. Sans la variable, rater une connexion via le domaine : la ligne montre `via=untrusted_proxy ip=X`.
2. Vérifier que X est bien cloudflared, mettre `TRUSTED_PROXY=X/32` (IP fixe dans le réseau Docker), redéployer.
3. Recommencer : `via=proxy` et ton IP publique. En LAN : `via=direct`.

### C. Mot de passe
Changer via ⚙, retirer `ADMIN_PASSWORD` de la stack, redéployer, se reconnecter. L'ancien doit être refusé.

### D. Sauvegarde et restauration
Arrêter la stack, copier tout /config (app.db et ses fichiers -wal/-shm compris), redémarrer.
Restaurer la copie dans un dossier neuf, lancer une seconde stack sur un autre port avec des disques de test.
Vérifier connexion, 2FA, notes, partages, dossiers Photos. La copie contient le secret TOTP et les liens : la protéger.

### E. Envoi > 100 Mo
`sha256sum` d'un fichier de 500 Mo, l'envoyer via le domaine, couper le réseau à mi-course, le rétablir
(ou resélectionner le même fichier), puis comparer le `sha256sum` sur le serveur.

### F. 2FA applicatif
Activer, se déconnecter, reconnecter avec un code ; réutiliser le même code doit échouer ; révoquer une session depuis un autre navigateur.

## Impact sur nasbox_mobile
- `POST /api/v1/login` `{user,password,code,client:"nasbox_mobile"}` → `{token,expires}`, puis `Authorization: Bearer`.
- 401 avec l'en-tête `X-TOTP: required` : demander le code. Ne pas conserver le mot de passe.
- Tout 401 : arrêter les requêtes en file et revenir à la connexion (sinon risque de bannissement).
- Envoyer un `User-Agent` parlant, par exemple `NasboxMobile/1.0 (Android; Galaxy S24 FE)`.
- Une session a les droits web (routes admin). Les jetons API permanents contournent la 2FA : les révoquer si le mobile ne les utilise plus.
- Nouvelles routes : `GET /api/v1/analyze?path=` → `{partial,items:[{name,dir,size,files}]}`.
  En session web seulement : `/security`, `/sessions`, `/audit`, `/totp/{setup|enable|disable}`.

# Nasbox

## Lancer
    sudo mkdir -p /mnt/ssd/nasbox/{cache,config}
    sudo chown -R 1000:1000 /mnt/ssd/nasbox
    ADMIN_PASSWORD='un-long-mot-de-passe' docker compose up -d --build
Adapter les chemins de docker-compose.yml. L'UID 1000 doit pouvoir écrire dans /data.
Teste d'abord sur une copie ou un dossier d'essai, à côté de FileBrowser Quantum.

## Cloudflare Zero Trust
1. L'application Access existante sur `domaine` protège tout (politique Allow pour ton seul compte).
2. Créer une 2e application « Self-hosted » : même domaine, chemin `s/*`.
3. Lui donner une politique d'action **Bypass**, Include : Everyone.
Vérifier en navigation privée : `/s/<token>` s'ouvre, `/` et `/api/v1/ping` demandent l'authentification.

## API
`Authorization: Bearer <jeton>` ; `/api/v1/files` (GET, DELETE ?path=), `/files/content` (GET, PUT corps brut, &overwrite=1),
`/files/mkdir` (POST), `/files/move` (POST ?path=&to=), `/shares`, `/ping`.
L'app Android devra aussi passer Cloudflare Access (service token) sur le domaine public.

## Limites
- Via Cloudflare (offre gratuite), un envoi est limité à 100 Mo ; en LAN, pas de limite. Un envoi par morceaux reste à ajouter.
- Le tampon SSD doit avoir la place du plus gros fichier envoyé.
- Un déplacement entre deux disques montés dans /data échoue.
- Après le premier build, conserver go.sum pour figer les versions.

## Production
- `TRUSTED_PROXY` : IP/32 de cloudflared vue par le conteneur (`docker network inspect <réseau>`). Jamais un réseau qui inclut tes clients LAN.
- `/config` et `/cache` : sur SSD, hors du dossier source.
- Mot de passe : le changer via ⚙, puis retirer `ADMIN_PASSWORD` de l'environnement.
- Droits : l'UID/GID 1000 doit lire et écrire sur chaque disque (`sudo -u '#1000' touch /mnt/…/test`, puis supprimer le test). Éviter `chmod 777`.

## Mise à jour
1. Sauvegarder /config (conteneur arrêté).
2. `docker compose build --pull --no-cache && docker compose up -d`
3. `docker image prune -f` ; dans l'application, ⚙ puis nettoyer les résidus.
Changer les versions de `golang:` et `alpine:` dans le Dockerfile quand elles ne sont plus maintenues.
Avec un go.sum figé : `go get -u ./... && go mod tidy` dans le conteneur golang.

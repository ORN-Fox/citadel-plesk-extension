# Citadel Security

Extension Plesk Obsidian qui affiche un tableau de bord de sécurité pour les domaines accessibles et ajoute une action « Audit sécurité » aux cartes de domaines.

## 🖼 Apercu 0.1.2

![Citadel Plesk Extension Dashboard](https://raw.githubusercontent.com/ORN-Fox/citadel-plesk-extension/master/_meta/screenshots/1.png)
![Citadel Plesk Extension Domain Page](https://raw.githubusercontent.com/ORN-Fox/citadel-plesk-extension/master/_meta/screenshots/2.png)

## Fonctionnement

- La page d'accueil de l'extension exécute les audits Composer et npm/Yarn sur les domaines accessibles à l'utilisateur Plesk et présente les résultats dans une vue d'ensemble. Les liens par domaine ouvrent l'audit détaillé.
- Les audits sont exécutés en synchrone à chaque affichage du tableau de bord; le temps de chargement augmente avec le nombre de projets et leurs dépendances.
- `Composer` est lancé pour tout projet PHP contenant `composer.json`, et seulement si `composer.lock` existe. Cela prend également en charge les applications PHP sans Laravel. L'audit cible directement les paquets verrouillés (`composer audit --locked`), même si `vendor/` n'est pas installé. Le PHAR Plesk est prioritaire sur les commandes `composer` du `PATH`. Le scanner cherche le PHP CLI du handler dans `.php-version` ou via l'API du domaine, puis un exécutable `php` dans le `PATH`; chaque candidat est vérifié comme CLI avant utilisation. Le binaire du processus Plesk n'est utilisé que si sa SAPI est déjà `cli`. Aucun PHP-FPM n'est utilisé pour l'audit; si aucun CLI n'est disponible, le scan est signalé comme indisponible.
- `npm` est lancé pour chaque projet avec `package.json` et `package-lock.json`.
- `Yarn` est pris en charge avec `package.json` et `yarn.lock`. Yarn Classic utilise `yarn audit --json`; Yarn Berry utilise `yarn npm audit --json --recursive`.
- Les manifestes sont recherchés dans la racine web, son parent direct et le repertoire d'hébergement Plesk. Il n'y a pas de parcours récursif.
- Composer est détecté dans le `PATH` du processus Plesk ou dans les emplacements du PHAR Plesk : `/usr/lib/plesk-9.0/composer.phar` (Debian/Ubuntu). Seuls les PHAR existants sont lancés. En cas d'échec, le tableau de bord affiche le PHP CLI utilisé et le détail renvoyé par Composer. Si Composer n'est pas installé, installez l'extension **PHP Composer** de Plesk.
- `npm` et `yarn` sont recherchés dans le `PATH` du processus ainsi que dans les répertoires Node.js gérés par Plesk (`/opt/plesk/node/<version>/bin`). Ces répertoires sont également ajoutés au `PATH` des commandes afin que leurs scripts puissent trouver `node`. L'extension n'installe pas ces outils : configurez le gestionnaire Yarn dans Plesk ou rendez son exécutable accessible à l'extension. Si l'outil reste introuvable, le tableau de bord affiche un diagnostic et l'audit Node.js concerné reste indisponible.
- Un clic déclenche les audits en synchrone et peut effectuer des requetes vers les registres de paquets. Cet extension n'installe et ne modifie aucune dépendance.

## Installation sur un serveur Plesk

1. Comprésser le contenu de ce dossier en ZIP, en gardant `meta.xml` à la racine de l'archive.
2. Téléversé le ZIP de l'extension sur le serveur via SFTP (exemple /var/www/) 
3. Dans Plesk, ouvrir **Outils et parametres > Terminal SHH** : éxécuter cette commande pour installer l'extension `plesk bin extension -i /var/www/citadel-security-<version>.zip`.
4. Ouvrir l'extension Citadel Security pour afficher le tableau de bord, ou ouvrir **Websites & Domains** en vue dynamique et cliquer l'icône d'audit d'un domaine hébergé.

Le workspace local ne contient pas de serveur Plesk : l'affichage du bouton et l'accés aux classes SDK doivent donc etre validés sur une instance Obsidian de test. L'extension cible Plesk 18.0.19 ou plus récent.

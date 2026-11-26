# Citadel Security

Extension Plesk Obsidian qui affiche un tableau de bord de sécurité pour les domaines accessibles et ajoute une action « Audit sécurité » aux cartes de domaines.

## Fonctionnement

- La page d'accueil de l'extension exécute les audits Composer et npm/Yarn sur les domaines accessibles à l'utilisateur Plesk et présente les résultats dans une vue d'ensemble. Les liens par domaine ouvrent l'audit détaillé.
- Les audits sont exécutés en synchrone à chaque affichage du tableau de bord; le temps de chargement augmente avec le nombre de projets et leurs dépendances.
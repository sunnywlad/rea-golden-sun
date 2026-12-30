# Golden Sun × REA

L'analyse par rétro-ingénierie du jeu Golden Sun (Game Boy Advance, 2001) : retrouver les fonctions dans la ROM, puis suivre un sprite jusqu'à l'écran et prouver que l'analyse est juste. Pour les curieux de la rétro-ingénierie qui veulent voir une démarche complète, avec ses preuves.

Ce dépôt contient les scripts, les rapports et les empreintes. Il ne contient aucun contenu du jeu.

## Le problème et le résultat

Une ROM est un bloc d'octets sans noms ni limites de fonctions. Une analyse peut y paraître juste et être fausse. Ici, chaque étape laisse une preuve que l'on peut refaire.

- **Fonctions retrouvées** : 2 223 des 2 253 fonctions de référence dans le projet retenu, soit 98,67 % ([étape 26](work/step26.md)). Les 30 dernières ont été récupérées ensuite, dans une copie séparée ([étape 34](work/step34.md)).
- **Un sprite suivi jusqu'à l'écran** : décodage, envoi en mémoire vidéo, couleurs et miroir. Le résultat est comparé à celui de l'émulateur mGBA : aucun écart sur 1 024 pixels, dans les deux orientations ([étape 31](work/step31.md)).

## Essayer

Il faut [uv](https://docs.astral.sh/uv/) et votre propre ROM de Golden Sun (USA, Europe), de SHA1 `5c4695205413df7db52b9a184815a07783999971`. Nommez-la exactement `work/rom/Golden Sun (USA, Europe).gba`.

Exemple : reconstruire le sprite et contrôler son miroir ([étape 30](work/step30.md)).

```sh
uv run --no-project --with unicorn==2.1.4 python scripts/audit_sprite_rgb.py work/step30_rgb_verification.json
sha256sum work/step30_rgb_verification.json
```

L'empreinte attendue est dans le rapport de l'étape. Les autres étapes se refont de la même façon : le rapport `work/stepNN.md` donne la commande et l'empreinte. Certaines demandent aussi une copie des dépôts de référence dans `external/`, au commit noté dans [external_references.json](work/external_references.json), et mGBA 0.10.5 à l'étape 31.

## Comment c'est fait

1. **Préparer** (étapes 0 à 6) : cartographier la ROM et monter le banc d'analyse, avec Ghidra et [REA](https://github.com/morluto/rea).
2. **Retrouver les fonctions** (étapes 7 à 26, puis 34) : des scripts proposent des fonctions, les créent dans Ghidra et vérifient que rien d'autre n'a changé.
3. **Comprendre un sprite** (étapes 27 à 32) : exécuter le code du jeu dans un banc d'essai, puis comparer à mGBA et à une version HTML5 du moteur.
4. **Ranger** (étape 33) : archiver les projets intermédiaires et indexer les étapes.

L'état détaillé est dans [RUN_STATE.md](RUN_STATE.md).

## Limites

- La récupération est guidée par un désassemblage de référence. Ce n'est pas une détection autonome.
- La comparaison à l'écran porte sur une image d'un seul sprite, dans un émulateur et non sur une console.
- Le code C produit par Ghidra aide à lire. Son équivalence avec le jeu n'est pas démontrée.

## Crédits et droits

L'analyse s'appuie sur le désassemblage gsret/goldensun, sur [alchemy](https://github.com/PascalPixel/alchemy), [Game Tools Collection](https://github.com/RyudoSynbios/game-tools-collection), [goldensun_html5](https://github.com/jjppof/goldensun_html5) et [mGBA](https://github.com/mgba-emu/mgba).

Golden Sun appartient à Nintendo et Camelot. Ne publiez jamais la ROM, une image, une sauvegarde, un bloc de données extrait ni un projet Ghidra. Pour contribuer, installez le contrôle qui refuse ces fichiers avant un commit :

```sh
cp hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

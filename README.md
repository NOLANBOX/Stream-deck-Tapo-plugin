<p align="center">
  <img src="com.nolanbox.tapo.sdPlugin/imgs/plugin.png" width="82" alt="">
</p>
<h1 align="center">Tapo local pour Stream Deck</h1>
<p align="center">Allumez et éteignez vos prises Tapo depuis le Stream Deck.<br>Chaque touche affiche l’état de son appareil, même après un changement dans l’application Tapo.</p>

<p align="center">
  <strong><a href="https://raw.githubusercontent.com/NOLANBOX/Stream-deck-Tapo-plugin/main/dist/com.nolanbox.tapo.streamDeckPlugin">Télécharger le plugin pour Windows et macOS</a></strong>
  · <a href="https://github.com/NOLANBOX/Stream-deck-Tapo-plugin/releases">Versions</a>
</p>

Le fichier installable est dans [dist](dist/), avec son [empreinte SHA-256](dist/SHA256SUMS.txt).

## Installer la première prise

1. Installez ou mettez à jour [Elgato Stream Deck](https://www.elgato.com/downloads) en version **6.6 ou ultérieure** sur Windows 10/11 ou macOS 12 ou ultérieur.
2. Téléchargez le fichier **[com.nolanbox.tapo.streamDeckPlugin](https://raw.githubusercontent.com/NOLANBOX/Stream-deck-Tapo-plugin/main/dist/com.nolanbox.tapo.streamDeckPlugin)**. Double-cliquez dessus et confirmez l’installation dans Stream Deck. Le plugin contient tout le nécessaire.
3. Dans l’application mobile **Tapo**, ouvrez la prise, puis la **roue dentée → Informations sur l’appareil**. Relevez son adresse IP. L’ordinateur et la prise doivent pouvoir communiquer sur le même réseau local.
4. Dans Stream Deck, faites glisser **Tapo local → Marche / Arrêt** sur une touche. Renseignez l’adresse IP et choisissez **Basculer**, **Allumer** ou **Éteindre**. Utilisez le champ **Titre** de Stream Deck pour nommer la touche, par exemple *Bureau*.
5. Saisissez l’e-mail et le mot de passe du compte TP-Link associé à la prise. Cliquez sur **Tester et enregistrer**. Le test lit l’état actuel sans changer l’alimentation.

Pour ajouter une autre prise, placez l’action sur une deuxième touche et indiquez son IP. Le même compte est utilisé pour toutes les touches.

<p align="center"><img src="docs/configuration.png" width="360" alt="Panneau de configuration en français avec une P110 simulée en marche"></p>

## Lire les touches

| <img src="com.nolanbox.tapo.sdPlugin/imgs/setup.svg" width="68" alt="Plus"> | <img src="com.nolanbox.tapo.sdPlugin/imgs/on.svg" width="68" alt="Éclair"> | <img src="com.nolanbox.tapo.sdPlugin/imgs/off.svg" width="68" alt="Cercle"> | <img src="com.nolanbox.tapo.sdPlugin/imgs/busy.svg" width="68" alt="Points"> | <img src="com.nolanbox.tapo.sdPlugin/imgs/offline.svg" width="68" alt="Croix"> |
|:---:|:---:|:---:|:---:|:---:|
| À configurer | En marche | À l’arrêt | En attente | Erreur |

**Basculer** relit l’état réel avant de l’inverser. **Allumer** et **Éteindre** laissent la prise telle quelle si elle est déjà dans l’état demandé. Le plugin vérifie chaque changement et actualise les touches visibles toutes les 10 secondes. Une croix indique que l’état n’est pas confirmé. Sélectionnez la touche pour lire le diagnostic.

## Appareils compatibles

Le plugin cible les prises Wi-Fi individuelles des familles **P100, P105, P110, P110M, P115 et P125M**. La compatibilité dépend de la région et du micrologiciel. Le plugin détecte automatiquement **KLAP v1, KLAP v2 ou TPAP** en IPv4 sur le port 80. Un autre appareil Tapo, comme une ampoule, peut fonctionner s’il expose une commande marche / arrêt directe (`device_on`) avec l’un de ces protocoles.

Les anciens micrologiciels limités au protocole Tapo AES, les prises individuelles d’une multiprise, les appareils reliés à un hub, les caméras et les connexions uniquement Matter ne sont pas pris en charge. La première version a été vérifiée sur des appareils simulés. Les essais sur du matériel physique et avec les coffres Windows et macOS restent à faire.

## Compte et confidentialité

- Les commandes circulent entre l’ordinateur et l’IP privée indiquée. Le plugin ne contacte aucun service cloud Tapo et n’effectue aucune recherche automatique sur le réseau.
- Le mot de passe et l’e-mail sont chiffrés entre le panneau de configuration et le plugin. Le profil de touche conserve l’IP, le mode et une empreinte de l’appareil.
- **Mémoriser dans le coffre du système** enregistre le compte dans le Gestionnaire d’identification Windows ou le Trousseau macOS. Décochez cette option pour le garder uniquement en mémoire jusqu’à l’arrêt du plugin.
- Pour changer de compte ou supprimer les identifiants avant une désinstallation, cliquez sur **Oublier → Oui, déconnecter**. Cela concerne toutes les touches Tapo. Les adresses et les modes restent configurés.

## Dépannage

| Symptôme | Vérification |
|---|---|
| Appareil injoignable | Vérifiez l’IP dans Tapo et l’alimentation. Un réseau invité, un VPN ou l’isolation Wi-Fi peuvent empêcher l’accès local. |
| Connexion refusée | Vérifiez la casse de l’e-mail et le mot de passe du compte propriétaire. Si nécessaire, consultez **Moi → Tapo Lab → Compatibilité avec les applications tierces** dans Tapo. Cette option dépend du micrologiciel. Lisez l’avertissement de TP-Link avant toute activation. |
| L’appareil a changé | Le routeur a pu réattribuer l’IP. Le plugin bloque alors la commande. Vérifiez la nouvelle adresse et refaites **Tester et enregistrer**. Une réservation DHCP sur la box permet de garder une adresse stable. |
| Coffre indisponible | Déverrouillez le coffre du système ou utilisez la session temporaire. |
| Commande non confirmée | Vérifiez l’état dans Tapo avant de réessayer. Le plugin ne renvoie pas automatiquement une écriture dont la réponse s’est perdue. |

Pour [signaler un problème](https://github.com/NOLANBOX/Stream-deck-Tapo-plugin/issues), indiquez le modèle, la version du micrologiciel, le système et le message affiché. Gardez vos identifiants et vos informations réseau privés.

## Développement

La compilation utilise Node.js 22.12 ou ultérieur, npm et `tar`. Le plugin livré s’exécute dans Node.js 20, intégré à Stream Deck.

```sh
npm ci
npm run build
npm test
npm run pack
```

Le premier build télécharge les modules natifs du coffre pour Windows et macOS, en x64 et ARM64. Il vérifie les empreintes SHA-512 de `package-lock.json`. Le paquet créé et validé par la CLI Elgato se trouve dans `dist/`. Les tests utilisent des prises simulées en boucle locale. Le test d’intégration du SDK s’exécute sous Linux pour isoler les coffres réels.

Le transport TPAP est adapté de [tapo-lan 1.0.0](https://www.npmjs.com/package/tapo-lan/v/1.0.0) sous [licence MIT](com.nolanbox.tapo.sdPlugin/LICENSE-tapo-lan.txt). Les notices des autres dépendances sont incluses dans le paquet. [python-kasa](https://github.com/python-kasa/python-kasa) documente les variantes de protocole et [Home Assistant](https://www.home-assistant.io/integrations/tplink/#third-party-compatibility) détaille les options de compatibilité des applications tierces.

Projet indépendant de NOLANBOX, sans affiliation avec TP-Link ou Elgato.

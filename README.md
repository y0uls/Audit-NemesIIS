# 🛡️ Audit NemesIIS

**Vos serveurs IIS sont-ils protégés contre NemesIIS (CVE-2026-142748)… et ont-ils déjà été attaqués ?**
Un script PowerShell, un double-clic, un rapport HTML clair. Rien n'est modifié sur les serveurs.

![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white)
![Windows Server](https://img.shields.io/badge/Windows%20Server-2016%20%E2%86%92%202025-0078D4?logo=windows&logoColor=white)
![Lecture seule](https://img.shields.io/badge/mode-lecture%20seule-2e7d32)
![Sans dépendance](https://img.shields.io/badge/d%C3%A9pendances-aucune-607d8b)

![Aperçu du rapport (données fictives)](docs/apercu-rapport.png)

---

## 🤔 Pourquoi cet outil ?

NemesIIS est une faille d'exécution de code à distance, **sans authentification**, dans la compilation à la volée d'ASP.NET (.NET Framework 3.5 et 4.6.2 à 4.8.1). Le correctif est sorti le **08/12/2026** et l'exploitation de masse a commencé **dès le lendemain**.

Installer le correctif ne suffit donc pas : un serveur patché le 14 a pu être compromis le 10. L'outil répond séparément aux deux questions :

| Verdict | La question | Exemples |
|---|---|---|
| **Vulnérabilité** | Le serveur peut-il être exploité **aujourd'hui** ? | 🔴 Vulnérable · 🟠 MAJ Windows manquante · 🟢 Corrigé · 🟢 Non concerné |
| **Attaque** | A-t-il été **visé**, et avec quel résultat ? | 🔴 Compromission possible · 🟠 Non exclue · 🔵 Attaqué sans succès · 🟢 Aucune attaque |

## ✨ Ce qui est vérifié

- **Correctifs** : version réelle de `System.Web.dll` (plus fiable que `Get-HotFix`, qui affiche le KB avant le redémarrage), KB de décembre 2026, mise à jour Windows du 10/12/2026 (IIS2Bleed), redémarrage en attente.
- **Exposition** : IIS actif, ASP.NET installé, pools en code managé.
- **Attaques** : recherche des requêtes NemesIIS dans les journaux IIS (W3SVC) et HTTP.sys (HTTPERR), converties en heure locale. Chaque requête est classée (reconnaissance, charge, sonde d'exécution, commande système) avec son **résultat probable**, déduit :
  - du code HTTP renvoyé ;
  - de la présence sur le serveur du dossier WinSxS visé ;
  - des fichiers compilés par ASP.NET dans les minutes qui suivent (`Temporary ASP.NET Files`).
- **Journaux** : jours sans journal et dernière écriture avant chaque trou. Les jours habituellement sans activité (week-ends, jours fériés d'un serveur utilisé aux heures de bureau) sont reconnus automatiquement et ne comptent pas comme des trous.
- **Traces système** : fichiers connus de la campagne, web shells, tâches planifiées, services, démarrage automatique, modules IIS, exécutables récents, abonnements WMI, exclusions Defender, comptes locaux.
- **Contrôleurs de domaine** : comptes et ordinateurs créés pendant la période, groupes privilégiés modifiés, délégations sensibles, GPO modifiées (au lieu de lister tous les comptes du domaine).
- **Remédiation déjà faite** : détecte le renouvellement des clés ASP.NET (`machineKey`).
- **Serveur restauré** : avec `-RestoreDate`, la période couverte par la sauvegarde est séparée de celle du serveur d'origine.

Chaque serveur reçoit en plus une **liste d'actions à faire** et un **résumé rédigé**, prêt à coller dans une note (bouton *Copier* dans le rapport).

## 🚀 Démarrage rapide

**Le plus simple :** téléchargez **`Audit-NemesIIS.exe`** depuis la page [Releases](../../releases/latest), déposez-le sur un serveur ou sur votre poste d'administration, puis double-cliquez dessus.

**Avec le script :** placez `Test-NemesIIS.ps1` et `Audit-NemesIIS.cmd` dans le même dossier, puis double-cliquez sur **`Audit-NemesIIS.cmd`**.

Dans les deux cas :

1. Windows demande l'élévation (droits administrateur), puis un menu s'affiche.
2. Choisissez quoi analyser :
   - `1` : ce serveur ;
   - `2` : une liste de serveurs (saisie ou fichier `.txt`) ;
   - `3` : tous les serveurs Windows de l'Active Directory.
3. Répondez aux questions (analyse complète, date de début, autre compte) ; à la fin, l'outil propose d'ouvrir le rapport HTML.

## ⌨️ En ligne de commande

```powershell
# Menu interactif
.\Test-NemesIIS.ps1

# Machine locale, sans menu
.\Test-NemesIIS.ps1 -Local

# Quelques serveurs
.\Test-NemesIIS.ps1 -ComputerName SRV-WEB01, SRV-WEB02

# Tout le parc, correctifs seulement (rapide)
.\Test-NemesIIS.ps1 -AllServersFromAD -Quick

# Serveur restauré depuis une sauvegarde du 11/12 à 23 h
.\Test-NemesIIS.ps1 -ComputerName SRV-WEB01 -RestoreDate '2026-12-11 23:00'
```

| Paramètre | Rôle | Défaut |
|---|---|---|
| `-ComputerName` | Serveurs à analyser (via WinRM) | — |
| `-Local` | Analyse la machine locale | — |
| `-AllServersFromAD` | Tous les serveurs Windows actifs de l'AD | — |
| `-Credential` | Compte pour la connexion WinRM | session en cours |
| `-Quick` | Correctifs uniquement, sans journaux ni traces | non |
| `-Since` | Début de la période analysée (`AAAA-MM-JJ`) | `2026-12-08` |
| `-RestoreDate` | Date de la sauvegarde restaurée (`AAAA-MM-JJ HH:mm`), un serveur à la fois | — |
| `-KnownPathPattern` | Regex de logiciels non signés à classer « Info » | — |
| `-OutputPath` | Où créer le dossier du rapport | Bureau |
| `-MaxHits` | Nombre maximum de requêtes détaillées par serveur | `5000` |
| `-ThrottleLimit` | Serveurs analysés en parallèle | `16` |

## 📦 L'exécutable

L'exe contient tout le script : aucun fichier à poser à côté.

**Vérifier l'exe téléchargé.** L'empreinte SHA256 est indiquée dans les notes de chaque release. Comparez-la avec :

```powershell
Get-FileHash .\Audit-NemesIIS.exe -Algorithm SHA256
```

**Le compiler vous-même.** Double-cliquez sur **`Compiler.bat`**. Il :

1. installe le module [PS2EXE](https://github.com/MScholtes/PS2EXE) pour votre compte s'il manque ;
2. compile `Test-NemesIIS.ps1` en `Audit-NemesIIS.exe` (64 bits, élévation demandée au lancement) ;
3. affiche l'empreinte SHA256 à reporter dans les notes de la release.

Le numéro de version se règle en haut du fichier (`set "VERSION=1.0.0.0"`). Un fichier `audit.ico` placé à côté est utilisé comme icône, sinon l'icône par défaut est utilisée.

> [!NOTE]
> L'exe est compilé en 64 bits : en 32 bits, Windows redirige les chemins système et certains contrôles seraient faussés.
> Un exe PS2EXE non signé peut être bloqué par l'antivirus ou l'EDR. Signez-le avec votre certificat de signature de code, ou ajoutez-le en exception.

## 📁 Ce que vous obtenez

Un dossier `NemesIIS-audit-AAAAMMJJ-HHMM` (sur le Bureau par défaut) :

| Fichier | Contenu |
|---|---|
| `00-Rapport.html` | Le rapport complet, à ouvrir dans un navigateur (imprimable en PDF) |
| `00-Rapport.txt` | Le rapport tel qu'affiché dans la console |
| `01-Synthese.csv` | Une ligne par serveur, avec les deux verdicts et le résumé |
| `02-Requetes-NemesIIS.csv` | Chaque requête d'attaque, avec son résultat probable |
| `03-IP-sources.csv` | Les adresses d'origine, prêtes à bloquer |
| `04-Traces-systeme.csv` | Tout ce qui a été relevé sur le système |
| `05-Journaux-IIS.csv` | L'inventaire des journaux IIS |

> [!CAUTION]
> Ces fichiers contiennent des noms de serveurs, des adresses IP et des comptes : ne les publiez pas. Le `.gitignore` du dépôt les exclut.

## 🔎 Lire le rapport

**Résultat probable d'une requête d'attaque**

| Résultat | Signification |
|---|---|
| redirigée / rejetée | Code 3xx, ou rejet par HTTP.sys : la requête n'a pas atteint ASP.NET |
| échec certain | Code 4xx et dossier WinSxS visé absent du serveur |
| échec probable | Aucune compilation ASP.NET juste après la requête |
| à vérifier | Cible présente ou réponse 2xx/5xx, sans preuve dans un sens ou dans l'autre |
| succès possible / compilation observée | À analyser en priorité : le serveur est à traiter comme compromis |

**Niveaux des traces système**

- 🔴 **Suspect** : correspond à un indicateur connu ou à un emplacement typique d'attaquant.
- 🟡 **À valider** : créé ou modifié pendant la période, sans signature valide. Souvent légitime (mise à jour logicielle), mais c'est à vous d'en décider.
- ⚪ **Info** : signé par un éditeur valide, ou déjà présent avant la période.

<details>
<summary><b>Indicateurs recherchés</b></summary>

- Chemins de requête : `/:“` (guillemet typographique), traversée `/.../` vers `WinSxS\…aspnet_webadmin…`, `Shared Sub New`
- En-têtes : `X-Marker`, `X-NemesIIS`, `X-VulTriggered`, marqueurs `NEMESIIS-RCE`
- Fichiers : `o_xxxxxx.txt` dans `C:\Windows\Temp`, `gp.exe`, `netsvc.exe`, `nm-helper.exe`, `m15.dll`, dossier `C:\ProgramData\netsvc`
- Comportement : `w3wp.exe` qui lance `vbc.exe`, `csc.exe`, `cmd.exe` ou `powershell.exe` (à confirmer dans votre EDR)

</details>

<details>
<summary><b>Versions corrigées et correctifs attendus</b></summary>

| `System.Web.dll` | Version corrigée |
|---|---|
| .NET 4.8.1 | 4.8.9366.0 |
| .NET 4.8 | 4.8.4813.0 |
| .NET 4.6.2 à 4.7.2 | 4.7.4152.0 |
| .NET 3.5 (2016 / 2019 / 2022-2025) | 2.0.50727.8990 / .9077 / .9192 |

| OS | Correctif NemesIIS | MAJ Windows du 10/12/2026 |
|---|---|---|
| Server 2016 | KB5137295 (.NET 4.8) ou KB5134786 (.NET 3.5 / 4.6.2-4.7.2) | KB5143581 |
| Server 2019 | KB5137289 (.NET 4.8) ou KB5137290 (.NET 4.7.2) | KB5143582 |
| Server 2022 | KB5137284 (.NET 4.8.1) ou KB5137287 (.NET 4.8) | KB5143584 |
| Server 2025 | KB5137282 | KB5143580 (hotpatch : KB5143588) |
| Server 2012 / 2012 R2 | aucun correctif : isoler ou migrer | — |

</details>

## ⚙️ Prérequis

- Windows PowerShell **5.1**, lancé **en administrateur**.
- Pour les serveurs distants : **WinRM** actif (`Enable-PSRemoting -Force`, port TCP 5985) et un compte administrateur de ces serveurs.
- Pour `-AllServersFromAD` : le module **ActiveDirectory** (RSAT) sur la machine qui lance l'audit.

## 🔒 Ce que l'outil ne fait pas

- **Il ne modifie rien.** Seule exception : `netsh http flush logbuffer`, qui écrit sur disque les journaux IIS encore en mémoire.
- **Il n'envoie rien sur Internet.** Il ne parle qu'à vos serveurs (WinRM) et, si vous le demandez, à votre Active Directory.
- **Il ne remplace pas une analyse forensique.** Ses conclusions reposent sur les journaux disponibles et sur des heuristiques. Un attaquant qui a effacé ses traces peut passer inaperçu. En cas de doute, isolez le serveur et faites appel à votre EDR ou à un prestataire de réponse à incident.

## ⚠️ Avertissement

Outil fourni tel quel, sans garantie. Testez-le d'abord sur un serveur hors production. Projet indépendant, sans lien avec Microsoft.

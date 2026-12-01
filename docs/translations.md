# ABA in other languages

ABA's app, Windows installer and website speak English, Spanish,
Portuguese (Brazil), French and German. This page is for whoever changes
their words: where the words live, the rules, and the glossary every
language follows.

## Where the words are

| What | Where | Checked by |
|---|---|---|
| The app's page | `cmd/aba-app/frontend/js/i18n/<lang>.js` (`en.js` is the source) | `cmd/aba-app/i18n_test.go`: every key in every language, the same `{values}`, an `other` branch in every plural/select, no key unused, no key missing |
| Words ABA's Go code writes that the app shows (bait names, health checks, the checklist after a catch) | the same catalogs, as `"go:<the English exactly>"` (not in `en.js`) | `TestGoWordsStillExist`: the English is still in the Go code |
| The Windows installer | `installer/messages.iss` (`[CustomMessages]`, `lang.Name=` per language, and the few `[Messages]` ABA words its own way), included by `installer/aba.iss`, and the official Inno Setup `.isl` files | `installer/build` `TestSetupMessagesInEveryLanguage` (every message in every language, the same `%1`s), and the installer build compiles every language |
| The website | `scripts/sitei18n/<lang>.json` ([English, translation] pieces of `site/index.html`); `go run ./scripts/sitei18n` writes `site/es/`, `site/pt-br/`, `site/fr/`, `site/de/`. The words `site/js/site.js` writes are in it, per language | `go test ./scripts/sitei18n`: the pages are up to date, nothing a reader sees is still English, every page has every language's hreflang |

The app picks the language the system uses (Windows' display language,
macOS's preferred languages, Linux's `LANGUAGE`/`LANG`), English if ABA
doesn't have it, unless Settings › Display says otherwise. Portuguese
from Portugal gets the Brazilian words.

## What stays English, and why

- **ABA's reports** (the autopsy after a catch: its headline, the steps,
  the whole text, "Copy the whole report", the shareable file): the
  service writes them at the moment of the catch, for whoever helps you,
  and they're the same in the terminal (`aba alerts show`). In another
  language the app shows its own short summary first (from what the
  report found: "nothing left this PC", "can't tell"), then the report's
  words, marked as English for screen readers.
- **Messages from ABA's command-line tool** that the app relays (the
  reason an action failed, the health check's details): the app says what
  happened in its language and adds the tool's reason in English.
- **The terminal** (`aba` itself): its text stays English. It is the
  tool administrators and helpers use, and its messages are written
  across hundreds of places in the code; translating it isn't worth the
  risk of a wrong word in a command people copy.
- **Phone alerts and the weekly summary**: sent by the service, which
  doesn't know who reads them. English.
- **Windows' own notification** after an update: written by the service,
  English.
- **The app's developer self-test window** (`--selftest`, `--probe`).
- **Ransomware undo's file reasons** beyond the common ones ("changed while
  it ran, and scrambled" and the like are translated; a rare reason, a
  note about a folder it couldn't read, or a step of a restore in
  progress come from the service in English, marked as English). The
  suffix a damaged file gets, “(damaged copy)”, is part of the file's name
  and stays English in every language.
- **On the website**: the pictures of the app (they show it in English;
  the live demo runs in the page's language), the recorded video's
  captions (described in the page's language, quoted in English), and the
  GitHub pages it links to (the footer says so).
- **The website's guides** (`site/what-is-an-infostealer/` and the other
  guide folders): English only for now. The front page links to them in
  every language and says they're in English; each guide's `hreflang`
  names only itself.

## Rules

- **Never overclaim.** ABA catches stealers that open a bait; it doesn't
  "protect against all malware", "guarantee", "stop every threat". Say
  what it does, as plainly as the English does. "Detect and freeze all
  infostealers." is the site's headline in English; the FAQ carries the
  limits. Translate the limits as carefully as the claims.
- **Calm and plain.** Short sentences, "you", no exclamation marks, no
  scare words. Spanish and Portuguese use *tú* / *você*; French uses
  *vous*; German uses *Sie* (what people expect from software that
  guards their passwords).
- **No sentences glued together in code.** Every sentence is one message
  with `{values}`; a plural is `{n, plural, one {…} other {…}}`
  (French: `one` covers 0 and 1); a choice is `{x, select, … other {…}}`.
  The machine is `{os, select, darwin {Mac} linux {computer} other {PC}}`
  in the language's own words and grammar (French: *ce PC*, *ce Mac*,
  *cet ordinateur*).
- **Typography:** French puts a no-break space (U+202F or U+00A0) before
  `: ; ? !` and uses « guillemets »; German uses „Anführungszeichen“;
  Spanish and Portuguese use “comillas”. Keep `›` in menu paths
  (Settings › Phone alerts).
- Names stay names: ABA, NetShield, ntfy, Discord, Pushover, Telegram,
  Windows, macOS, Linux, Chrome, MetaMask, HaGeZi, canarytokens.org.

## Glossary

| English | Español | Português (Brasil) | Français | Deutsch |
|---|---|---|---|---|
| bait | cebo | isca | appât | Köder |
| plant a bait | colocar un cebo | colocar uma isca | poser un appât | einen Köder auslegen |
| replant | volver a colocar | recolocar | reposer | neu auslegen |
| trap | trampa | armadilha | piège | Falle |
| freeze / frozen | congelar / congelado | congelar / congelado | geler / gelé | einfrieren / eingefroren |
| held in ice | atrapado en el hielo | preso no gelo | pris dans la glace | im Eis gefangen |
| unfreeze once | descongelar una vez | descongelar uma vez | dégeler une fois | einmal auftauen |
| kill it | finalizarlo | encerrar | l'arrêter | beenden |
| it's mine | es mío | é meu | c'est le mien | gehört mir |
| cut its internet | cortarle internet | cortar a internet dele | lui couper Internet | Internet sperren |
| take the PC offline | desconectar el PC | desconectar o PC | déconnecter le PC | den PC vom Netz trennen |
| let go of everything | soltarlo todo | liberar tudo | tout relâcher | alles freigeben |
| catch / caught | captura / atrapado | captura / pego | prise / attrapé | Fang / erwischt |
| stealer (infostealer) | ladrón de datos | ladrão de dados | voleur de données | Datendieb |
| likely stealer | probable ladrón de datos | provável ladrão de dados | voleur de données probable | wahrscheinlicher Datendieb |
| suspicious | sospechoso | suspeito | suspect | verdächtig |
| hidden miner | minero oculto | minerador oculto | mineur caché | versteckter Miner |
| clipper | clipper (cambia direcciones copiadas) | clipper | clipper | Clipper |
| the safe test | la prueba segura | o teste seguro | le test sans risque | der sichere Test |
| protection level | nivel de protección | nível de proteção | niveau de protection | Schutzstufe |
| Alert only / Balanced / Strict | Solo avisar / Equilibrado / Estricto | Só avisar / Equilibrado / Rigoroso | Alerte seule / Équilibré / Strict | Nur warnen / Ausgewogen / Streng |
| learning mode | modo aprendizaje | modo de aprendizado | mode apprentissage | Lernmodus |
| trusted | de confianza | confiáveis | approuvés | vertrauenswürdig |
| phone alerts | alertas en el móvil | alertas no celular | alertes sur le téléphone | Handy-Benachrichtigungen |
| full report | informe completo | relatório completo | rapport complet | vollständiger Bericht |
| evidence | pruebas | evidências | preuves | Beweise |
| fingerprint (SHA-256) | huella | impressão digital | empreinte | Fingerabdruck |
| webhook | webhook | webhook | webhook | Webhook |
| shut down (a webhook) | desactivar | desativar | désactiver | abschalten |
| canary tokens | canary tokens | canary tokens | canary tokens | Canary Tokens |
| NetShield | NetShield | NetShield | NetShield | NetShield |
| block list | lista de bloqueo | lista de bloqueio | liste de blocage | Sperrliste |
| unblock | desbloquear | desbloquear | débloquer | freigeben |
| health check | revisión | verificação | vérification | Systemprüfung |
| upkeep | mantenimiento | manutenção | entretien | Wartung |
| flight recorder | registro de vuelo | gravador de voo | enregistreur de vol | Flugschreiber |
| instant freeze | congelación instantánea | congelamento instantâneo | gel instantané | Sofort-Einfrieren |
| clipboard bait | cebo del portapapeles | isca da área de transferência | appât du presse-papiers | Zwischenablage-Köder |
| miner trap | trampa para mineros | armadilha de mineração | piège à mineurs | Miner-Falle |
| Settings › Display | Ajustes › Pantalla | Configurações › Exibição | Paramètres › Affichage | Einstellungen › Anzeige |
| ransomware | ransomware | ransomware | rançongiciel | Ransomware |
| ransomware undo (the feature) | deshacer ransomware | desfazer ransomware | restauration après rançongiciel | Ransomware-Wiederherstellung |
| Settings › Undo | Ajustes › Deshacer | Configurações › Desfazer | Paramètres › Restauration | Einstellungen › Wiederherstellung |
| a copy of your disk (snapshot) | una copia del disco (instantánea) | uma cópia do disco (snapshot) | une copie du disque (instantané) | eine Kopie des Laufwerks (Snapshot) |
| restore | restaurar | restaurar | restaurer | wiederherstellen |
| shadow copies (Windows) | instantáneas | cópias de sombra | clichés instantanés | Schattenkopien |
| infostealer (on the website) | infostealer | infostealer | infostealer | Infostealer |

## Changing words

1. Change `en.js` (and the Go code, for a `go:` message).
2. Change the same key in every other language. A key that's new in
   English fails `TestCatalogsHaveEveryMessageInEveryLanguage` until it's
   in all of them: that's on purpose.
3. `cd cmd/aba-app && go test -run 'Catalog|GoWords' .` and the page tests
   (`uitest`: every screen in every language, nothing cut off).

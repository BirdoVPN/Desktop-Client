; NSIS installer hooks for BirdoVPN (wired via bundle.windows.nsis.installerHooks).
;
; The app registers an elevated launch-at-login Scheduled Task
; ("BirdoVPN Launch At Login" — see commands/settings.rs set_autostart_windows)
; because the requireAdministrator exe can never be launched from the HKCU Run
; key. The uninstaller must remove that task, or it lingers pointing at a
; missing exe and fires a silent failure at every logon.
;
; This file is !included near the top of Tauri's installer.nsi (line 36 in
; tauri-bundler 2.10.0 and 2.10.6, from @tauri-apps/cli 2.12.0 and 2.12.6),
; BEFORE the template defines MANUFACTURER,
; PRODUCTNAME and MANUPRODUCTKEY. Code outside the NSIS_HOOK_* macros is
; parsed right here, so it uses its own literals; NSIS_HOOK_PREINSTALL, which
; expands later, checks at compile time that they match the template's.

!include LogicLib.nsh

; ── D8 (owner decision 2026-10-01): publisher "Birdo Networks Ltd" ─────────
;
; tauri.conf.json `bundle.publisher` is the template's MANUFACTURER. It does
; NOT name the Apps & features entry: that key is
; ...\CurrentVersion\Uninstall\${PRODUCTNAME} ("BirdoVPN"), so an upgrade
; rewrites the SAME entry, Publisher value included, and there is one entry.
; What the publisher does name is the install's own record,
; Software\${MANUFACTURER}\${PRODUCTNAME}, whose default value is the install
; folder. Every release up to 1.4.45 wrote it under "Birdo VPN". Under the new
; name it is missing, and the template then
;   - installs into the DEFAULT folder (.onInit, RestorePreviousInstallLocation),
;     not the one the user chose, leaving the old folder behind; and
;   - when the user picks "Uninstall before installing" on its reinstall page,
;     runs the old uninstaller with `_?=` and an EMPTY folder.
; So the old record is adopted before any page reads it. Once the install has
; succeeded it is kept as a mirror of the new one (see NSIS_HOOK_POSTINSTALL).
; User data never depended on the publisher: it lives under the bundle
; identifier and the fixed BirdoVPN names below.
;
; The install is per-machine (tauri.conf.json `installMode`, checked in
; NSIS_HOOK_PREINSTALL), so the records are HKLM's. Where the template may
; have switched SHCTX to the current user by then — the uninstaller does,
; after "Delete the application data" — the machine records are named as
; HKLM explicitly (REVIEW-WIN2-016).
!define BIRDO_MANUKEY "Software\Birdo Networks Ltd"
!define BIRDO_MANUPRODUCTKEY "${BIRDO_MANUKEY}\BirdoVPN"
!define BIRDO_LEGACY_MANUKEY "Software\Birdo VPN"
!define BIRDO_LEGACY_MANUPRODUCTKEY "${BIRDO_LEGACY_MANUKEY}\BirdoVPN"

Var BirdoAdoptedLegacyRecord
Var BirdoOutPathBeforeAdoption

; Carry the old publisher's record over to the new one, once, if this machine
; has only the old one. Runs from the GUI init (GUI and passive installs, the
; in-app updater's included), before the reinstall and folder pages, and again
; from NSIS_HOOK_PREINSTALL for a silent install, which has no GUI init.
Function BirdoAdoptLegacyRecord
  ; R1 (below): note what this install replaces while its entry still exists.
  Call BirdoNotePriorInstall
  Push $0
  ReadRegStr $0 SHCTX "${BIRDO_MANUPRODUCTKEY}" ""
  ${If} $0 == ""
    ReadRegStr $0 SHCTX "${BIRDO_LEGACY_MANUPRODUCTKEY}" ""
    ${If} $0 != ""
      WriteRegStr SHCTX "${BIRDO_MANUPRODUCTKEY}" "" $0
      StrCpy $BirdoAdoptedLegacyRecord 1
      ; .onInit fell back to the default folder for lack of the record; the
      ; folder to update is the old install's. A folder given with /D stays.
      ${If} $INSTDIR == "$PROGRAMFILES64\BirdoVPN"
        StrCpy $INSTDIR $0
      ${EndIf}
    ${EndIf}
  ${EndIf}
  Pop $0
FunctionEnd

; Not installed after all: leave the registry as the old install had it.
Function BirdoForgetAdoptedRecord
  ${If} $BirdoAdoptedLegacyRecord == 1
    DeleteRegKey SHCTX "${BIRDO_MANUPRODUCTKEY}"
    DeleteRegKey /ifempty SHCTX "${BIRDO_MANUKEY}"
  ${EndIf}
FunctionEnd

; Modern UI calls these from the .onGUIInit and .onUserAbort it generates
; (the template defines neither name itself).
!define MUI_CUSTOMFUNCTION_GUIINIT BirdoAdoptLegacyRecord
!define MUI_CUSTOMFUNCTION_ABORT BirdoForgetAdoptedRecord

; MR-3026: where NSIS_HOOK_PREINSTALL keeps what a failed in-app update must do
; (birdo_update_failed there). Empty before that hook, and once it has run.
Var BirdoUpdateFailed
; The installed exe's, xray's and wintun's sizes and times before this install
; changed anything (BirdoAppStamp). Empty: there was no exe, or the old version
; may be incomplete.
Var BirdoOldApp

; MR-3027: the programs that had the exe open at the last look, if all of them
; can be closed (BirdoExeHolders). Else empty.
Var BirdoExeOpenIn

; MR-3479: what BirdoMoveAside did with the old files, a letter for each, the
; last file's first. m: it has a second name. w: it is written over. n: there was
; none. Empty: there is nothing to put back.
Var BirdoAside

; REVIEW-WIN2-014: a FAILED install — not a cancel — must forget the adopted
; record too: the template's "BirdoVPN is running" abort after
; NSIS_HOOK_PREINSTALL, a WebView2 abort, a file error. .onUserAbort covers
; only Cancel, and the template defines no .onInstFailed.
;
; MR-3026: and start BirdoVPN again, if an in-app update closed it. A silent
; install gets here at once; one with a window, only when the user closes it.
;
; MR-3027: and, before that, say who had the exe at the last look, if it was a
; program that can be closed. The template's check then closes it or stops the
; install, and in a silent install it does not say which program it was.
;
; MR-3479: and put the old files back, if they have stepped aside: an install that
; stops while it copies leaves the old version whole, and says which file it was.
; Only a file that had to be written over cannot come back (BirdoPutBack).
Function .onInstFailed
  Call BirdoForgetAdoptedRecord
  ${If} $BirdoExeOpenIn != ""
    Push "at the last check: open in $BirdoExeOpenIn"
    Call BirdoLogInstallWait
    StrCpy $BirdoExeOpenIn ""
  ${EndIf}
  ${If} $BirdoAside != ""
    Call BirdoNameFailedCopy
    Call BirdoPutBack
  ${EndIf}
  ${If} $BirdoUpdateFailed != ""
    Call $BirdoUpdateFailed
  ${EndIf}
FunctionEnd

; The installer language MUI keeps beside the old publisher's record, for the
; user who ran an old installer.
!macro BIRDO_DROP_LEGACY_LANGUAGE
  DeleteRegValue HKCU "${BIRDO_LEGACY_MANUPRODUCTKEY}" "Installer Language"
  DeleteRegKey /ifempty HKCU "${BIRDO_LEGACY_MANUPRODUCTKEY}"
  DeleteRegKey /ifempty HKCU "${BIRDO_LEGACY_MANUKEY}"
!macroend

; The old publisher's record, and its language value. Only the "BirdoVPN"
; product key: a 1.0.0 install (product "Birdo VPN") has a record of its own
; under the same parent.
!macro BIRDO_DROP_LEGACY_PUBLISHER_RECORD
  DeleteRegKey HKLM "${BIRDO_LEGACY_MANUPRODUCTKEY}"
  DeleteRegKey /ifempty HKLM "${BIRDO_LEGACY_MANUKEY}"
  !insertmacro BIRDO_DROP_LEGACY_LANGUAGE
!macroend

; REVIEW-WIN2-008: stop a running BirdoVPN with the template's OWN macro,
; called EXACTLY as the template calls it, on this one line only. Both hooks
; that need a stopped app use this macro (NSIS_HOOK_PREUNINSTALL; and
; NSIS_HOOK_PREINSTALL before it uninstalls an MSI-era install, and before the old
; files step aside: MR-3664, MR-3479).
;
; tauri-bundler 2.10.0 (CLI 2.12) changed the macro's first parameter from an
; executable NAME to an executable PATH that it hands to Restart Manager
; (RmRegisterResources -> RmGetList -> RmShutdown). Given the old bare
; "${MAINBINARYNAME}.exe", the new macro matches nothing, reports "not
; running", and the hooks silently stop protecting the live session.
; tests.yml's frontend job runs scripts/ci/check-nsis-hook-macros.sh, which
; fails the PR if this call ever differs from the template compiled into the
; locked @tauri-apps/cli, or if the call appears on more than this one line.
!macro BIRDO_STOP_APP_IF_RUNNING
  !insertmacro CheckIfAppIsRunning "$INSTDIR\${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
!macroend

; The main exe's name, for the functions below: they are parsed before the
; template defines MAINBINARYNAME (NSIS_HOOK_PREINSTALL checks that they match).
!define BIRDO_MAIN_EXE "birdo-vpn-desktop.exe"

; MR-2606: delete the file named on the stack, retrying while it is held.
; NSIS_HOOK_PREUNINSTALL calls it for the main exe, which it has just run
; twice and which the template deletes straight after the hook, once, with a
; Delete that fails on a held file without a word: the exe, and then the whole
; install folder (RMDir "$INSTDIR"), were left behind. CI's install smoke saw
; it three times, with nothing running.
;
; What held it is not known: something that has the file for a moment after a
; run (a scanner, the image's teardown), which Restart Manager, as the
; template's CheckIfAppIsRunning uses it, did not find or could not stop. The
; retry does not depend on what it is. The install smoke models the symptom
; (scripts/ci/nsis-install-smoke.ps1: the exe undeletable for the uninstall's
; first seconds), and fails without this.
;
; Deleting it here, not waiting for "free" and leaving the Delete to the
; template, means the test is the act itself. It is safe: a file that can be
; deleted is not running, so the template's check after this hook still finds
; nothing, and the template deletes the exe anyway. Bounded: 120 tries 250 ms
; apart (30 s). After that the template's own Delete runs as it always did.
;
; The progress page would otherwise sit unchanged through the wait, and a
; folder left after it would be silent: the first retry says what it waits
; for, and giving up says what is left and that it needs removing by hand.
Function un.BirdoDeleteWhenFree
  Exch $0
  Push $1
  StrCpy $1 0
  birdo_delete_try:
    Delete $0
    IfFileExists $0 0 birdo_delete_done
    IntOp $1 $1 + 1
    IntCmp $1 120 birdo_delete_gave_up
    IntCmp $1 1 0 birdo_delete_wait birdo_delete_wait
    DetailPrint "Waiting for ${BIRDO_MAIN_EXE} to be released..."
  birdo_delete_wait:
    Sleep 250
    Goto birdo_delete_try
  birdo_delete_gave_up:
    DetailPrint "Could not delete $0 (still in use after 30 s). If $INSTDIR is still there after the uninstall, remove it by hand."
  birdo_delete_done:
  Pop $1
  Pop $0
FunctionEnd

; ── WIN2-012: the MSI-era install ──────────────────────────────────────────
;
; From b15aece (2026-04-16, productName "BirdoVPN") to 79fd4ae (2026-07-29),
; every release also built an MSI from Tauri's default WiX template
; (tauri.conf.json "wix": null; CLI 2.9.6 to 2.11.4), with publisher
; "Birdo VPN". That MSI:
;   - installed per-machine into [ProgramFiles64Folder]BirdoVPN, which is THIS
;     installer's default folder. It installed the same birdo-vpn-desktop.exe
;     and resources, the same birdo:// key (HKLM\Software\Classes\birdo) and
;     the same Public Desktop BirdoVPN.lnk;
;   - registered its own Apps & features entry, Uninstall\{ProductCode}: a
;     new GUID per build, DisplayName "BirdoVPN", Publisher "Birdo VPN",
;     WindowsInstaller = 1, UninstallString "MsiExec.exe /X{ProductCode}".
;     Every build shares the UpgradeCode {A5391D09-4F7F-5D63-841B-D35670681DB4},
;     a UUID v5 of "BirdoVPN.exe.app.x64";
;   - put "Uninstall BirdoVPN.lnk" (msiexec /x [ProductCode]) into that same
;     folder, and BirdoVPN.lnk into a Start-menu folder of its own.
; (Read from the tables of a 1.3.2 MSI of that era. Root 2, HKLM, holds
; Classes\birdo; Root 1, HKCU, holds Software\Birdo VPN\BirdoVPN\InstallDir.)
;
; The template's WiX migration (PageReinstall) matches DisplayName plus
; ${MANUFACTURER}, which has been "Birdo Networks Ltd" since D8, so it no
; longer finds that entry (REVIEW-WIN2-012). It never ran for a silent
; install at all. Left alone, the MSI keeps a second Apps & features entry.
; Uninstalling it later, from there or from its shortcut, deletes the exe,
; the resources, birdo:// and the desktop shortcut that this install now
; owns. Deleting only its entry would not help either: Windows Installer
; would still own those files, and the shortcut would still uninstall it.
;
; So each such entry goes before any file is laid down:
;   - Windows Installer reports the product installed (state 5): run
;     `msiexec /x "{ProductCode}" /qn`. The files it deletes are the old
;     version's; ours are written right after. When msiexec cannot remove it,
;     see MR-3065 below. A running BirdoVPN is stopped
;     first (BIRDO_STOP_APP_IF_RUNNING), so none of its files is in use. That
;     check only covers $INSTDIR: an MSI installed into a custom folder is not
;     stopped first, which is the template's own blind spot, and msiexec then
;     likely answers 3010.
;   - Windows Installer does not know it (-1): the entry is a leftover that
;     can only fail to uninstall, so only the entry is deleted.
;   - Any other state: left alone.
; The entry's UninstallString is never run. Nothing else matches: the key
; must be a real {GUID} (a ProductCode; IIDFromString checks it), with
; DisplayName exactly "BirdoVPN", Publisher exactly "Birdo VPN" and
; WindowsInstaller = 1. A 1.0.0 MSI (product "Birdo VPN", its own folder) is
; a different product and is not touched. With no such entry (the usual
; case), nothing happens.
!define BIRDO_UNINSTALL_ROOT "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
!define BIRDO_MSI_ERA_PUBLISHER "Birdo VPN"

; If msiexec answered 3010, the finish page offers a restart, as Modern UI
; does whenever the reboot flag is set. "Later" is its default, so that a
; reflexive Finish does not restart a machine the user is working on. (Read
; by the template's MUI_PAGE_FINISH, which comes after this file.)
!define MUI_FINISHPAGE_REBOOTLATER_DEFAULT

Var BirdoMsiEraRemoved

; ── MR-3065: an old MSI that cannot be removed is said, not passed over ──────
;
; msiexec can fail to remove the MSI-era install. Until MR-3065 the install then
; carried on and ended as a success, and Windows listed BirdoVPN twice: removing
; the old entry later deletes this install's files, birdo:// and the desktop
; shortcut (WIN2-012, above). Now, by msiexec's answer:
;   - 1618, another installation is running: msiexec is asked again every 2 s,
;     within the 30 s that this install's waits share (MR-3027,
;     BirdoInstallWaitedMs). The wait is logged as the others are.
;   - 1612, 1619, 1620: Windows cannot open its own copy of the old MSI, so no
;     removal can ever work, from here or from Apps & features. Only its entry
;     goes, with the "Uninstall BirdoVPN.lnk" (msiexec /x) in the install
;     folder, and only if the entry's folder is this install's (compared as
;     long paths: the MSI wrote the short form). The files are this install's.
;   - Anything else (1603, still busy after the wait, msiexec did not start, a
;     state that is left alone, a folder that is not ours): the entry stays.
; The install itself goes on either way: a damaged MSI must not block every
; later update, and every later install tries the removal again. But it no
; longer ends as a plain success. Once the files are in (NSIS_HOOK_POSTINSTALL),
; each entry still there is recorded in HKLM\SOFTWARE\BirdoVPN OldVersionLeft
; ("{ProductCode} why", "; " between two), and the user is told:
;   - an install with its window: a message, after the files are copied;
;   - an in-app update (/UPDATE): no message box, which would hold up the
;     restart of the app and its VPN. OldVersionLeftNotice = 1 asks the app to
;     show the text once, at its next start (commands/update_resume.rs);
;   - a silent or passive install: exit code 3 instead of 0.
; An install that leaves no such entry deletes both values, and so does the
; uninstaller. Only an administrator can write there.
!define BIRDO_OLD_VERSION_LEFT_VALUE "OldVersionLeft"
!define BIRDO_OLD_VERSION_NOTICE_VALUE "OldVersionLeftNotice"
!define BIRDO_MSI_BUSY_RETRY_MS 2000
; The app's own text is OLD_VERSION_LEFT_COPY in src/components/OldVersionLeftDialog.tsx:
; the same, but for its last sentence. Backticks, because the text has both
; kinds of quote.
!define BIRDO_OLD_VERSION_LEFT_TEXT `BirdoVPN is installed, but Windows could not remove an older version of it.$\n$\nPlease do not remove the older "BirdoVPN" entry in Windows' list of apps: that would also delete files of the new version.$\n$\nRestart your PC, then run this installer again.`

Var BirdoOldVersionLeft

; Stack in: a path. Stack out: its long form without a trailing backslash; the
; path as it was if Windows cannot say; "" for "".
Function BirdoLongPath
  Exch $0
  Push $1
  Push $2
  ${If} $0 != ""
    System::Call 'kernel32::GetLongPathNameW(w r0, w .r1, i ${NSIS_MAX_STRLEN}) i .r2'
    ${If} $2 > 0
    ${AndIf} $2 < ${NSIS_MAX_STRLEN}
      StrCpy $0 $1
    ${EndIf}
    StrCpy $1 $0 1 -1
    ${If} $1 == "\"
      StrCpy $0 $0 -1
    ${EndIf}
  ${EndIf}
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; MR-3065 (above): Stack in: the {ProductCode} key of an MSI-era entry whose
; MSI Windows can no longer open. Stack out: "" if its entry and its uninstall
; shortcut are gone, else why they stay. `==` ignores case, as Windows does
; for paths.
Function BirdoDropGoneMsiEntry
  Exch $0
  Push $1
  Push $2
  ReadRegStr $1 HKLM "${BIRDO_UNINSTALL_ROOT}\$0" "InstallLocation"
  Push $1
  Call BirdoLongPath
  Pop $1
  Push $INSTDIR
  Call BirdoLongPath
  Pop $2
  ${If} $1 != ""
  ${AndIf} $1 == $2
    DetailPrint "Windows can no longer open its copy of the old BirdoVPN MSI $0: removing its Apps & features entry"
    DeleteRegKey HKLM "${BIRDO_UNINSTALL_ROOT}\$0"
    ; Its "Uninstall BirdoVPN" shortcut runs msiexec /x for the same product.
    Delete "$INSTDIR\Uninstall BirdoVPN.lnk"
    StrCpy $0 ""
  ${Else}
    StrCpy $0 "its folder is not this install's"
  ${EndIf}
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: the name of an Uninstall subkey. Stack out: 1 if it is an MSI-era
; BirdoVPN entry, else 0. Reads the 64-bit view, where the x64 MSI registered
; (the template's SetContext has set SetRegView 64 by now).
Function BirdoIsMsiEraEntry
  Exch $0
  Push $1
  Push $2
  Push $3
  StrCpy $2 0
  StrLen $1 $0
  ${If} $1 = 38
    ; Only a real {GUID} may reach msiexec: the key name becomes its
    ; ProductCode argument. IIDFromString parses nothing but the braced
    ; 8-4-4-4-12 hex form, and the System plugin prints the GUID back in that
    ; form (upper case), so the round trip must give the key's own text. `==`
    ; ignores case, so a lower-case key still matches. Since IIDFromString
    ; accepted the key, it holds only hex digits, and ignoring case cannot
    ; let anything else through. ($3 is compared as text: a failed System
    ; call leaves "error" there, which a numeric compare would read as 0.)
    System::Call 'ole32::IIDFromString(w r0, g .r1) i .r3'
    ${If} $3 == 0
    ${AndIf} $1 == $0
      ReadRegStr $1 HKLM "${BIRDO_UNINSTALL_ROOT}\$0" "DisplayName"
      ${If} $1 S== "BirdoVPN"
        ReadRegStr $1 HKLM "${BIRDO_UNINSTALL_ROOT}\$0" "Publisher"
        ${If} $1 S== "${BIRDO_MSI_ERA_PUBLISHER}"
          ReadRegDWORD $1 HKLM "${BIRDO_UNINSTALL_ROOT}\$0" "WindowsInstaller"
          ${If} $1 == 1
            StrCpy $2 1
          ${EndIf}
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
  StrCpy $0 $2
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: the {ProductCode} key of an MSI-era entry. Stack out: 1 if the
; entry is gone afterwards, else 0. MR-3065: an entry that stays is added to
; $BirdoOldVersionLeft, with why.
Function BirdoRemoveMsiEraEntry
  Exch $0
  Push $1
  Push $2
  ; MR-3065: why the entry stays, if it does.
  StrCpy $2 ""
  ; Each state on its own. Anything but these two is left alone: -2
  ; INVALIDARG, 1 ADVERTISED, 2 ABSENT (another user's), or a failed call
  ; ("error", which reads as 0 here).
  System::Call 'msi::MsiQueryProductStateW(w r0) i .r1'
  ${If} $1 = -1
    ; INSTALLSTATE_UNKNOWN: Windows Installer has no such product.
    DetailPrint "Removing the leftover Apps & features entry $0 of the old BirdoVPN MSI"
    DeleteRegKey HKLM "${BIRDO_UNINSTALL_ROOT}\$0"
  ${ElseIf} $1 = 5
    ; INSTALLSTATE_DEFAULT: installed (per machine, as the MSI era was).
    DetailPrint "Uninstalling the old BirdoVPN MSI $0"
    ; msiexec /x, asked again while another installation runs (MR-3065).
    Push $0
    Call BirdoMsiexecRemove
    Pop $1
    ${If} $1 == 0
      StrCpy $BirdoMsiEraRemoved 1
    ${ElseIf} $1 == 3010
      ; ERROR_SUCCESS_REBOOT_REQUIRED: removed, but a file that was in use
      ; goes only at the next restart. The GUI finish page then offers that
      ; restart, defaulting to "later" (MUI_FINISHPAGE_REBOOTLATER_DEFAULT,
      ; above); silent and passive installs, which skip that page, only
      ; record it.
      StrCpy $BirdoMsiEraRemoved 1
      SetRebootFlag true
    ${ElseIf} $1 == 1612
    ${OrIf} $1 == 1619
    ${OrIf} $1 == 1620
      ; MR-3065 (above): Windows cannot open its copy of the old MSI. Only the
      ; entry goes, if its folder is ours.
      Push $0
      Call BirdoDropGoneMsiEntry
      Pop $2
      ${If} $2 != ""
        StrCpy $2 "msiexec $1, $2"
      ${EndIf}
    ${ElseIf} $1 == 1618
      StrCpy $2 "another installation was still running (msiexec 1618)"
    ${Else}
      ; msiexec failed (1603, for example) or did not start: the MSI and its
      ; entry stay, with the code in the details and in the log above.
      StrCpy $2 "msiexec $1"
    ${EndIf}
  ${Else}
    DetailPrint "Leaving $0 alone (Windows Installer state $1)"
    StrCpy $2 "Windows Installer state $1"
  ${EndIf}
  ClearErrors
  ReadRegStr $1 HKLM "${BIRDO_UNINSTALL_ROOT}\$0" "DisplayName"
  ${If} ${Errors}
    StrCpy $0 1
  ${Else}
    ; MR-3065: still listed, so NSIS_HOOK_POSTINSTALL says so.
    ${If} $2 == ""
      StrCpy $2 "still listed"
    ${EndIf}
    DetailPrint "The old BirdoVPN MSI $0 is still installed: $2"
    ${If} $BirdoOldVersionLeft != ""
      StrCpy $BirdoOldVersionLeft "$BirdoOldVersionLeft; "
    ${EndIf}
    StrCpy $BirdoOldVersionLeft "$BirdoOldVersionLeft$0 $2"
    StrCpy $0 0
  ${EndIf}
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: 0 to count the MSI-era entries, 1 to remove them. Stack out: how
; many there were.
Function BirdoMsiEraEntries
  Exch $R0
  Push $R1
  Push $R2
  Push $R3
  Push $R4
  StrCpy $R1 0
  StrCpy $R3 0
  ${Do}
    EnumRegKey $R2 HKLM "${BIRDO_UNINSTALL_ROOT}" $R1
    ${If} $R2 == ""
      ${ExitDo}
    ${EndIf}
    Push $R2
    Call BirdoIsMsiEraEntry
    Pop $R4
    ${If} $R4 = 1
      IntOp $R3 $R3 + 1
      ${If} $R0 = 1
        Push $R2
        Call BirdoRemoveMsiEraEntry
        Pop $R4
        ; Gone: the next key has moved up to this index.
        ${If} $R4 = 1
          ${Continue}
        ${EndIf}
      ${EndIf}
    ${EndIf}
    IntOp $R1 $R1 + 1
  ${Loop}
  StrCpy $R0 $R3
  Pop $R4
  Pop $R3
  Pop $R2
  Pop $R1
  Exch $R0
FunctionEnd

; ── R1 (#287 follow-up M2): the legacy-upgrade marker ──────────────────────
;
; #287 (first released after 1.4.47) moved the elevated client's trust out of
; the user's reach: the settings key to the admin-only %ProgramData%\BirdoVPN,
; the DNS journal with it, a signed resume record. The app migrates — trusts,
; once — what a pre-#287 install left in the user's reach (the old key
; sources, an unsigned settings.json, the %APPDATA% DNS journal, the unsigned
; 1.4.47 resume record) ONLY on the first start after this installer has
; written BIRDO_LEGACY_UPGRADE_VALUE, and consumes it (utils/protected_dir.rs,
; decide_legacy_upgrade_window). A fresh install, a new Windows account or a
; deleted key gets no marker, so nothing in the user's reach is ever trusted
; there.
;
; It is written (NSIS_HOOK_POSTINSTALL, once the install has succeeded) when
; this install replaces:
;   - an NSIS install whose Apps & features entry says version
;     BIRDO_LAST_PRE_TRUST_VERSION or older; or
;   - an MSI-era install (WIN2-012, all of them 1.4.30 or older); or
;   - an install that still has an unconsumed marker of its own (its first
;     start has not happened yet): kept, since the reinstall page's "uninstall
;     before installing" runs the old uninstaller, which deletes it.
; The entry is read before anything can remove it: from the GUI init (via
; BirdoAdoptLegacyRecord, before the reinstall page) and from
; NSIS_HOOK_PREINSTALL for a silent install, which has neither. Never written
; for an entry with no version, or a newer one. HKLM, 64-bit view (the
; template's SetContext has set SetRegView 64 by now), which only an
; administrator can write. The uninstaller deletes an unconsumed marker
; (NSIS_HOOK_POSTUNINSTALL), so it never outlives the install it was for.
!define BIRDO_STATE_KEY "SOFTWARE\BirdoVPN"
!define BIRDO_LEGACY_UPGRADE_VALUE "LegacyUpgradePending"
!define BIRDO_LAST_PRE_TRUST_VERSION "1.4.47"

; MR-3026: the note of an in-app update that did not go in: the version it was
; to install. The app takes it at its next start (utils/protected_dir.rs,
; take_failed_update), and only with it puts back the VPN session that the
; update ended, in the version the user already had. An install that succeeds
; deletes it, and so does the uninstaller. Only an administrator can write
; there.
!define BIRDO_UPDATE_FAILED_VALUE "UpdateFailed"

Var BirdoPriorChecked
Var BirdoLegacyUpgrade
; MR-3479: the version that the entry names, from before this install. Empty: none.
Var BirdoPriorVersion

; D6c HIGH: the user's "Delete the application data" choice, saved in
; NSIS_HOOK_PREUNINSTALL before that hook zeroes $DeleteAppDataCheckboxState to
; suppress the template's own `RmDir /r` (which follows junctions in the user's
; folders, elevated). NSIS_HOOK_POSTUNINSTALL reads this to still clear the
; Credential Manager entries and the install registry records the template
; would have cleared. The per-user FOLDERS are deleted by the exe in
; PREUNINSTALL (`--remove-leftovers-and-exit --with-app-data`).
Var BirdoDeleteAppData

Function BirdoNotePriorInstall
  ${If} $BirdoPriorChecked = 1
    Return
  ${EndIf}
  StrCpy $BirdoPriorChecked 1
  Push $0
  Push $1
  ClearErrors
  ReadRegDWORD $0 HKLM "${BIRDO_STATE_KEY}" "${BIRDO_LEGACY_UPGRADE_VALUE}"
  ${IfNot} ${Errors}
    StrCpy $BirdoLegacyUpgrade 1
  ${EndIf}
  ReadRegStr $0 HKLM "${BIRDO_UNINSTALL_ROOT}\BirdoVPN" "DisplayVersion"
  StrCpy $BirdoPriorVersion $0
  ${If} $0 != ""
    ; 0: the same version, 2: older. 1: newer than the last pre-#287 one.
    ${VersionCompare} $0 "${BIRDO_LAST_PRE_TRUST_VERSION}" $1
    ${If} $1 != 1
      StrCpy $BirdoLegacyUpgrade 1
    ${EndIf}
  ${EndIf}
  Pop $1
  Pop $0
FunctionEnd

; ── MR-3027: wait for a program that has the exe open ──────────────────────
;
; Right after NSIS_HOOK_PREINSTALL the template's CheckIfAppIsRunning asks
; Restart Manager which programs have the installed exe open. If one of them is
; a program that this installer may not close (a scanner, for example), the
; template stops the install at once: exit code 2, with nothing said in a
; silent install. It asks only once, so a program that has the file for a
; moment is enough. CI saw upgrades stop within a quarter of a second with that
; code. On 2026-12-24 an installer with this wait named the program: "System",
; Windows itself, which had the exe for 281 ms, about two seconds after an
; installer had written it.
;
; So this waits first, while such a program has the exe: 250 ms between two
; looks, 30 s at most for the whole install, wherever it waits (before the
; template's check and in it, and over an MSI-era install the same once more;
; a wait for another installation, MR-3065, counts too).
; "Such a program" is one that Restart Manager says it cannot close, for any of
; its four reasons: no permission, another Windows session, a critical process, a
; critical service. On the first the template gives up without trying; on the
; others it tries, and gives up when that fails. A program that can be closed,
; BirdoVPN itself in the usual case, is left to the template, which closes it as
; before. (BirdoVPN open in another user's Windows session is the second reason:
; it is waited for too.) With nothing to wait for, each look costs one question to
; Restart Manager, and no wait.
;
; One answer decides. The same day another install had nothing to wait for here,
; and the template's check stopped it all the same, 0.2 s after its start. That
; check asks for itself, a moment later. Most likely somebody opened the exe in
; between; no log says who, so it is not proven. So the template's check starts
; with this look too (BIRDO_LAST_LOOK, below), and if nobody has the exe open,
; that is the end of the check.
;
; After 30 s the hook carries on, and the template's check stops the install as
; it always did. Over an MSI-era install that is before the MSI is removed, so
; the old version stays.
;
; An in-app update has closed BirdoVPN before it gets here: its VPN and its
; kill switch are off for as long as this waits.
;
; What it waited for is shown in the details, and kept in HKLM\SOFTWARE\BirdoVPN
; LastInstallWait, because a silent install shows no details and no install
; keeps them: the time (UTC), the next step ("the last check" is the template's),
; the wait, the program's name and the outcome, of the last install that had to
; wait (one that did not wait leaves it alone, unless it was an in-app update that
; failed: MR-3026 adds what it did next; or one that failed after a program that
; can be closed had the exe at the last look). Only an administrator can write
; there.
; The uninstaller deletes it, or, if it had to wait in vain itself, leaves its own
; line there (MR-3050).
!define BIRDO_INSTALL_WAIT_VALUE "LastInstallWait"
!define BIRDO_INSTALL_WAIT_MAX_MS 30000
; sizeof(RM_PROCESS_INFO): the process id and its start time (12 bytes), the
; program's name (256 characters), a service's name (64), four 32-bit fields.
!define BIRDO_RM_PROCESS_INFO_SIZE 668
; Restart Manager's reasons why a program cannot be closed: no permission (1),
; another session (2), a critical process (4), a critical service (8). Not 16,
; which means this installer itself.
!define BIRDO_RM_CANNOT_CLOSE 15
; Who has the file, when Restart Manager gives no name.
!define BIRDO_RM_NO_NAME "another program"

Var BirdoInstallWait
Var BirdoInstallWaitedMs ; by this install so far: all waits share one limit
Var BirdoExeFree ; 1: at the last look, nobody at all had the exe open

; MR-3050: the uninstaller asks the same question, once, and stops in the same
; way, so it waits too. NSIS wants its functions to have names of their own: the
; four functions below are written once, in a macro, and compiled for both.
!macro BIRDO_EXE_WAIT_FUNCTIONS un
; Stack in: a file. Stack out: the names of the programs that have it open, if
; one of them cannot be closed; else "", and if there are any, their names are in
; $BirdoExeOpenIn. $BirdoExeFree is 1 only if Restart Manager answered "nobody":
; not if programs that can be closed have the file, and not if it gave no answer.
Function ${un}BirdoExeHolders
  Exch $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  StrCpy $5 ""
  StrCpy $BirdoExeFree 0
  StrCpy $BirdoExeOpenIn ""
  !insertmacro RestartManager_StartSession $1
  ${If} $1 != ""
    ; The macro leaves its result in $0.
    !insertmacro RestartManager_RegisterFile $1 $0
    ${If} $0 == 0
      ; The template's own question: how many programs, and may they be closed.
      System::Call 'RSTRTMGR::RmGetList(i r1, *i .r2, *i 0, p 0, *i .r3) i .r0'
      ${If} $0 == 0
        StrCpy $BirdoExeFree 1
      ${ElseIf} $0 == ${ERROR_MORE_DATA}
        IntOp $3 $3 & ${BIRDO_RM_CANNOT_CLOSE}
        ${If} $3 = 0
          ; All of them can be closed. The names below are then only for the log.
          StrCpy $BirdoExeOpenIn "${BIRDO_RM_NO_NAME}"
        ${EndIf}
        ; The same question again, now with room for the names. It may have
        ; another answer by now. Nobody: the file was released in between, so
        ; it is free. One more program: then say so without a name, and the
        ; next look decides.
        StrCpy $5 "${BIRDO_RM_NO_NAME}"
        IntOp $3 $2 * ${BIRDO_RM_PROCESS_INFO_SIZE}
        System::Alloc $3
        Pop $4
        ${If} $4 <> 0
          System::Call 'RSTRTMGR::RmGetList(i r1, *i .r3, *i r2r2, p r4, *i .r3) i .r0'
          ${If} $0 == 0
            ${If} $2 = 0
              StrCpy $BirdoExeFree 1
            ${EndIf}
            StrCpy $5 ""
            StrCpy $3 $4
            ${DoWhile} $2 > 0
              System::Call '*$3(i, i, i, &w256 .r0)'
              ${If} $0 == ""
                StrCpy $0 "${BIRDO_RM_NO_NAME}"
              ${EndIf}
              ${If} $5 != ""
                StrCpy $5 "$5, "
              ${EndIf}
              StrCpy $5 "$5$0"
              IntOp $3 $3 + ${BIRDO_RM_PROCESS_INFO_SIZE}
              IntOp $2 $2 - 1
            ${Loop}
          ${EndIf}
          System::Free $4
        ${EndIf}
        ${If} $BirdoExeOpenIn != ""
          StrCpy $BirdoExeOpenIn $5
          StrCpy $5 ""
        ${EndIf}
      ${EndIf}
    ${EndIf}
    !insertmacro RestartManager_EndSession $1
  ${EndIf}
  StrCpy $0 $5
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: what the install does next, for the log. Stack out: "" if the exe is
; free, else who still has it open after the whole wait.
Function ${un}BirdoWaitForExe
  Exch $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  StrCpy $6 ""
  ${If} ${FileExists} "$INSTDIR\${BIRDO_MAIN_EXE}"
    StrCpy $5 ""
    ; $2: what this install has waited so far, an earlier wait included. $3: the
    ; same, counted as 250 ms a look. It only matters if the clock cannot be read.
    IntOp $3 $BirdoInstallWaitedMs + 0
    System::Call 'kernel32::GetTickCount() i .r1'
    IntOp $1 $1 - $3
    ${Do}
      Push "$INSTDIR\${BIRDO_MAIN_EXE}"
      Call ${un}BirdoExeHolders
      Pop $4
      System::Call 'kernel32::GetTickCount() i .r2'
      IntOp $2 $2 - $1
      ${If} $2 < $3
        StrCpy $2 $3
      ${EndIf}
      ${If} $4 == ""
      ${OrIf} $2 >= ${BIRDO_INSTALL_WAIT_MAX_MS}
        ${ExitDo}
      ${EndIf}
      ${If} $5 == ""
        DetailPrint "Waiting for $4 to release ${BIRDO_MAIN_EXE}..."
      ${EndIf}
      ; A look without a name does not replace the name that an earlier one had.
      ${If} $5 == ""
      ${OrIf} $4 != "${BIRDO_RM_NO_NAME}"
        StrCpy $5 $4
      ${EndIf}
      IntOp $3 $3 + 250
      Sleep 250
    ${Loop}
    ; $4: who has it now. $5: who had it at the looks before this one, if there
    ; were any. Both empty: it was free at once, and there is nothing to log.
    ${If} "$4$5" != ""
      IntOp $1 $2 - $BirdoInstallWaitedMs
      StrCpy $BirdoInstallWaitedMs $2
      ${If} $4 == ""
        StrCpy $4 "released"
      ${Else}
        ${If} $5 == ""
        ${OrIf} $4 != "${BIRDO_RM_NO_NAME}"
          StrCpy $5 $4
        ${EndIf}
        StrCpy $6 $4
        StrCpy $4 "still held"
      ${EndIf}
      Push "before $0: waited $1 ms for $5 ($4)"
      Call ${un}BirdoLogInstallWait
    ${EndIf}
  ${EndIf}
  StrCpy $0 $6
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: a line for the details and for LastInstallWait. One install can have
; more than one: it can wait twice (over an MSI-era install), and a failed in-app
; update says what it did next (MR-3026). Then the value holds them all.
Function ${un}BirdoLogInstallWait
  Exch $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7
  DetailPrint $0
  ; LS: the system time, UTC. Day, month, year, weekday, hour, minute, second.
  ${GetTime} "" "LS" $1 $2 $3 $4 $5 $6 $7
  StrCpy $0 "$3-$2-$1 $5:$6:$7 UTC $0"
  ${If} $BirdoInstallWait != ""
    StrCpy $0 "$BirdoInstallWait; $0"
  ${EndIf}
  StrCpy $BirdoInstallWait $0
  WriteRegStr HKLM "${BIRDO_STATE_KEY}" "${BIRDO_INSTALL_WAIT_VALUE}" $0
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

; The look that the template's check starts with (BIRDO_LAST_LOOK, below). It
; waits as the hook does, for what is left of the 30 s, and answers in
; $BirdoExeFree. If nothing is left of them, it only looks once. If there is no
; exe, that stays 0, and the template asks for itself.
Function ${un}BirdoLastLook
  StrCpy $BirdoExeFree 0
  ${If} $BirdoInstallWaitedMs < ${BIRDO_INSTALL_WAIT_MAX_MS}
    Push "the last check"
    Call ${un}BirdoWaitForExe
    ; Who still has the exe is not needed here. Exch and Pop take it off the
    ; stack and leave $0 as it was.
    Exch $0
    Pop $0
  ${ElseIf} ${FileExists} "$INSTDIR\${BIRDO_MAIN_EXE}"
    ; Nothing is left of the 30 s (another installation can have used them all,
    ; MR-3065). One look without a wait, so that one answer decides here too.
    Push "$INSTDIR\${BIRDO_MAIN_EXE}"
    Call ${un}BirdoExeHolders
    Exch $0
    Pop $0
  ${EndIf}
FunctionEnd
!macroend
!insertmacro BIRDO_EXE_WAIT_FUNCTIONS ""
!insertmacro BIRDO_EXE_WAIT_FUNCTIONS "un."

; MR-3027: the last look, inside the template's check. That check,
; CheckIfAppIsRunning, names the exe to Restart Manager with NSIS's own macro
; RestartManager_RegisterFile (Win\RestartManager.nsh, which the template includes
; before this file), and asks who has it open only if that left 0 in $0. So from
; here on that macro looks first, and leaves -1 if nobody has the exe. Then the
; check is over, and there is no second question that could have another answer.
; If somebody has the exe, the template goes on as before: it closes BirdoVPN, or
; it stops, after the whole wait.
;
; The functions above were compiled with NSIS's own macro. The System::Call is
; that macro's only line. The look is always about the main exe, so the build
; fails if the template ever names another file.
!macro BIRDO_LAST_LOOK
  !ifdef __UNINSTALL__
    Call un.BirdoLastLook
  !else
    Call BirdoLastLook
  !endif
  ${If} $BirdoExeFree = 1
    StrCpy $0 -1
  ${EndIf}
!macroend
!macroundef RestartManager_RegisterFile
!macro RestartManager_RegisterFile handle path
  !if "${path}" != "$INSTDIR\${BIRDO_MAIN_EXE}"
    !error "nsis-hooks.nsh: the last look is about ${BIRDO_MAIN_EXE}, not about ${path}"
  !endif
  System::Call 'RSTRTMGR::RmRegisterResources(i${handle},i1,*ws,i0,p0,i0,p0)i.r0' "${path}"
  ${If} $0 = 0
    !insertmacro BIRDO_LAST_LOOK
  ${EndIf}
!macroend

; MR-3065: Stack in: the {ProductCode} of an installed MSI-era install. Stack
; out: msiexec /x's exit code, or "not started". 1618
; (ERROR_INSTALL_ALREADY_RUNNING): another installation has Windows Installer
; for now. Asked again every 2 s, within the 30 s that this install's waits
; share (BIRDO_INSTALL_WAIT_MAX_MS); the wait goes into the details and
; LastInstallWait, as the exe's does. Here, below the waits it shares the limit
; with: BirdoRemoveMsiEraEntry, above them, calls it.
Function BirdoMsiexecRemove
  Exch $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  ; $2: the clock at the start, less what this install has waited before. $3:
  ; what it has waited, that included; counted as 2 s a look, which only matters
  ; if the clock cannot be read. $5: how many times msiexec said 1618.
  IntOp $3 $BirdoInstallWaitedMs + 0
  System::Call 'kernel32::GetTickCount() i .r2'
  IntOp $2 $2 - $3
  StrCpy $5 0
  ${Do}
    ClearErrors
    ExecWait '"$SYSDIR\msiexec.exe" /x "$0" /qn /norestart /l*v "$TEMP\BirdoVPN-msi-era-uninstall.log"' $1
    ${If} ${Errors}
      StrCpy $1 "not started"
    ${EndIf}
    DetailPrint "msiexec /x $0: $1 (log: $TEMP\BirdoVPN-msi-era-uninstall.log)"
    ${If} $1 != 1618
      ${ExitDo}
    ${EndIf}
    IntOp $5 $5 + 1
    System::Call 'kernel32::GetTickCount() i .r4'
    IntOp $4 $4 - $2
    ${If} $4 > $3
      StrCpy $3 $4
    ${EndIf}
    ${If} $3 >= ${BIRDO_INSTALL_WAIT_MAX_MS}
      ${ExitDo}
    ${EndIf}
    ${If} $5 = 1
      DetailPrint "Another installation is running. Waiting for it to end..."
    ${EndIf}
    Sleep ${BIRDO_MSI_BUSY_RETRY_MS}
    IntOp $3 $3 + ${BIRDO_MSI_BUSY_RETRY_MS}
  ${Loop}
  ${If} $5 > 0
    IntOp $4 $3 - $BirdoInstallWaitedMs
    StrCpy $BirdoInstallWaitedMs $3
    ${If} $1 == 1618
      StrCpy $2 "still running"
    ${Else}
      StrCpy $2 "ended"
    ${EndIf}
    Push "before removing the old MSI: waited $4 ms for another installation ($2)"
    Call BirdoLogInstallWait
  ${EndIf}
  StrCpy $0 $1
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; MR-3026: Stack in: a file. Stack out: its size and last-write time, or "" if
; there is none. A half-written file, and a new one, differ from the old one in
; this. (Size first; a WIN32_FILE_ATTRIBUTE_DATA is 36 bytes. It needs no access
; to the file itself, so a program that holds it does not matter.)
Function BirdoFileStamp
  Exch $0
  Push $1
  Push $2
  Push $3
  System::Alloc 36
  Pop $1
  System::Call 'kernel32::GetFileAttributesExW(w r0, i 0, p r1) i .r0'
  ${If} $0 = 1
    System::Call '*$1(i, l, l, l .r2, i .r3, i .r0)'
    StrCpy $0 "$3:$0 $2"
  ${Else}
    StrCpy $0 ""
  ${EndIf}
  System::Free $1
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; MR-3026: Stack out: the stamps of the installed files that run, the exe, xray
; and wintun, or "" if there is no exe. All three, because an install can stop
; between them: "Ignore" on a file that could not be written keeps the old one,
; and "Abort" on a later one then leaves files of two versions.
Function BirdoAppStamp
  Push $0
  Push $1
  Push "$INSTDIR\${BIRDO_MAIN_EXE}"
  Call BirdoFileStamp
  Pop $0
  ${If} $0 != ""
    Push "$INSTDIR\resources\xray.exe"
    Call BirdoFileStamp
    Pop $1
    StrCpy $0 "$0, $1"
    Push "$INSTDIR\resources\wintun.dll"
    Call BirdoFileStamp
    Pop $1
    StrCpy $0 "$0, $1"
  ${EndIf}
  Pop $1
  Exch $0
FunctionEnd

; MR-3664: end our own xray.exe (the program that carries Stealth) if it outlived
; the app. BirdoVPN 1.4.45 and older do not take it along when they end; from
; 1.4.46 on Windows ends it with the app (a job object). It keeps its file open. An
; install could not replace that, and the new version ran the old one; now the old
; file steps aside (MR-3479), and the old program would run on beside the new one.
;
; Ours is the program whose file is $INSTDIR\resources\xray.exe, by the full path
; that Windows gives for the running process. The name alone never counts: other
; VPN programs bring an xray.exe of their own. The path is read and the program
; ended through handles that are open together, so its process id cannot pass to
; another program in between.
;
; Called only once BirdoVPN itself is closed (BIRDO_STOP_APP_IF_RUNNING stops the
; install if it is not). It waits for each program that it ends, and then for the
; file, 5 s at most each time. Whatever comes of it, the install goes on.
!define BIRDO_XRAY_WAIT_MS 5000
; Room for 4096 process ids of 4 bytes.
!define BIRDO_PROCESS_IDS_SIZE 16384

Function BirdoEndOurXray
  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7
  Push $8
  ${If} ${FileExists} "$INSTDIR\resources\xray.exe"
    ; $1: our file. $2: the process ids. $3: their size in bytes. $4: how far we
    ; are. $7: how many were ended.
    Push "$INSTDIR\resources\xray.exe"
    Call BirdoLongPath
    Pop $1
    StrCpy $3 0
    StrCpy $4 0
    StrCpy $7 0
    System::Alloc ${BIRDO_PROCESS_IDS_SIZE}
    Pop $2
    ${If} $2 P<> 0
      System::Call 'kernel32::K32EnumProcesses(p r2, i ${BIRDO_PROCESS_IDS_SIZE}, *i .r3) i .r0'
      ${If} $0 = 0
        StrCpy $3 0
      ${EndIf}
    ${EndIf}
    ${DoWhile} $4 < $3
      IntPtrOp $5 $2 + $4
      System::Call '*$5(i .r5)'
      IntOp $4 $4 + 4
      ; 0x00101000: SYNCHRONIZE and PROCESS_QUERY_LIMITED_INFORMATION.
      System::Call 'kernel32::OpenProcess(i 0x00101000, i 0, i r5) p .r6'
      ${If} $6 P<> 0
        System::Call 'kernel32::QueryFullProcessImageNameW(p r6, i 0, w .r0, *i ${NSIS_MAX_STRLEN}) i .r8'
        ${If} $8 = 0
          StrCpy $0 ""
        ${EndIf}
        Push $0
        Call BirdoLongPath
        Pop $0
        ${If} $0 == $1
          ; 1: PROCESS_TERMINATE.
          System::Call 'kernel32::OpenProcess(i 1, i 0, i r5) p .r5'
          ${If} $5 P<> 0
            System::Call 'kernel32::TerminateProcess(p r5, i 1) i .r8'
            System::Call 'kernel32::CloseHandle(p r5)'
            ${If} $8 <> 0
              System::Call 'kernel32::WaitForSingleObject(p r6, i ${BIRDO_XRAY_WAIT_MS})'
              IntOp $7 $7 + 1
            ${EndIf}
          ${EndIf}
        ${EndIf}
        System::Call 'kernel32::CloseHandle(p r6)'
      ${EndIf}
    ${Loop}
    ${If} $2 P<> 0
      System::Free $2
    ${EndIf}
    ${If} $7 > 0
      DetailPrint "Ended the xray.exe that an earlier BirdoVPN left running."
      ; The file can stay in use for a moment after its program has ended.
      StrCpy $4 0
      ${Do}
        ; 0x40000000: GENERIC_WRITE. Shared with nobody. 3: only if it exists.
        System::Call 'kernel32::CreateFileW(w r1, i 0x40000000, i 0, p 0, i 3, i 0, p 0) p .r6'
        ${If} $6 P<> -1
          System::Call 'kernel32::CloseHandle(p r6)'
          ${ExitDo}
        ${EndIf}
        ${If} $4 >= ${BIRDO_XRAY_WAIT_MS}
          ${ExitDo}
        ${EndIf}
        IntOp $4 $4 + 250
        Sleep 250
      ${Loop}
    ${EndIf}
  ${EndIf}
  Pop $8
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

; ── MR-3479: the old files step aside ───────────────────────────────────────
;
; NSIS writes each new file over the old one. If Windows does not let it, NSIS
; asks "Abort, Retry, Ignore?", and in a silent install it answers "Ignore"
; itself: the old file stays, and the install still ends with 0. On 2026-12-24,
; 14 of 4,308 upgrades on CI's machines ended like that, with the old exe, though
; Restart Manager had just said that nobody had it open. What was in the way is
; not known. A program that has closed the file but still has it mapped, as a
; scanner may, fits: Windows then refuses to empty the file, and Restart Manager
; does not name that program.
;
; Such a file can still be renamed. So can one that runs, one that is marked
; read-only and one that nobody may write. So before the copy each old file gets
; a second name in its own folder, "<name>.<tag>.birdo-old", and NSIS writes to
; free paths. After the copy the second names are deleted. If the install stops
; in between, every old file gets its own name back, and the old version is whole.
; (Not a file that could only be written over: that one stays as the install left
; it. See BirdoPutBack.)
;
; BirdoMakeRoom does it, as the last step of NSIS_HOOK_PREINSTALL:
;   1. Windows keeps two lists of files that it deletes or renames at its next
;      start. If one of ours is on them, the new file would be gone after that
;      start, so the install stops and asks for the restart first. msiexec puts a
;      file there that was in use when it removed an old MSI.
;   2. Can each old file be renamed? If not, can it at least be written over, as
;      every install did until now? (Many programs open a file so that others may
;      write it, but not rename it.) If neither, look again every 250 ms, within
;      the 30 s that this install's waits share (MR-3027).
;   3. Rename them. One that can only be written over stays where it is.
; If there is no room by then, the install stops with exit code 2, as it does
; when the exe is held (MR-3027). Nothing has changed, and LastInstallWait says
; which file it was, Windows' error, and who has it open, if Restart Manager
; knows.
;
; Steps 1 and 2 also come before the removal of an old MSI (WIN2-012), because
; after it there is no old version left to go back to. There writing over is not
; enough: msiexec has to remove the files itself.
;
; NSIS_HOOK_POSTINSTALL looks whether the new files are there (BirdoLookAfterCopy)
; before it takes the install for one that went in.

; The files that this installer writes, below $INSTDIR: the exe first. Nothing
; else in that folder is looked at or renamed. The build fails if the generated
; script writes another file, or one of these no longer
; (scripts/ci/check-generated-nsis.sh).
!define BIRDO_OUR_FILES 5

; Stack in: 1 to BIRDO_OUR_FILES. Stack out: that file's name below $INSTDIR.
Function BirdoOurFile
  Exch $0
  ${If} $0 = 1
    StrCpy $0 "${BIRDO_MAIN_EXE}"
  ${ElseIf} $0 = 2
    StrCpy $0 "uninstall.exe"
  ${ElseIf} $0 = 3
    StrCpy $0 "resources\xray.exe"
  ${ElseIf} $0 = 4
    StrCpy $0 "resources\wintun.dll"
  ${Else}
    StrCpy $0 "resources\THIRD-PARTY-NOTICES.txt"
  ${EndIf}
  Exch $0
FunctionEnd

Var BirdoAsideTag ; what makes this install's second names its own
Var BirdoFileWhy ; why the last file that was looked at is in the way
Var BirdoFileOpenIn ; the programs that have it open, if Restart Manager knows any
Var BirdoOldUninstaller ; the old uninstall.exe's size and time, if it stayed

; Stack in: a file. Stack out: 1 if it can be written over, else 0. It asks for
; what NSIS asks for (GENERIC_WRITE, FILE_SHARE_READ), but with OPEN_EXISTING,
; which changes nothing. (So it does not see a mapping; renaming comes first.)
Function BirdoCanWrite
  Exch $0
  System::Call 'kernel32::CreateFileW(w r0, i 0x40000000, i 1, p 0, i 3, i 0, p 0) p .r0'
  ${If} $0 P<> -1
    System::Call 'kernel32::CloseHandle(p r0)'
    StrCpy $0 1
  ${Else}
    StrCpy $0 0
  ${EndIf}
  Exch $0
FunctionEnd

; Stack in: a file. Stack out: 0 if a new one can take its place: it can be
; renamed, or it is not there. Else Windows' error, with a "w" before it if the
; file can at least be written over.
Function BirdoLookAtFile
  Exch $0
  Push $1
  Push $2
  ; 0x00010000: DELETE, which renaming needs. 7: others may go on using the file.
  ; 3: OPEN_EXISTING. ?e: the last error.
  System::Call 'kernel32::CreateFileW(w r0, i 0x00010000, i 7, p 0, i 3, i 0, p 0) p .r1 ?e'
  Pop $2
  ${If} $1 P<> -1
    System::Call 'kernel32::CloseHandle(p r1)'
    StrCpy $0 0
  ${ElseIf} $2 = 2
  ${OrIf} $2 = 3
    StrCpy $0 0
  ${Else}
    Push $0
    Call BirdoCanWrite
    Pop $0
    ${If} $0 = 1
      StrCpy $0 "w$2"
    ${Else}
      StrCpy $0 $2
    ${EndIf}
  ${EndIf}
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: one of our files, which is in the way ($BirdoFileWhy, $BirdoFileOpenIn).
; Stack out: the words for the window. It is "in use" only if somebody has it open:
; a program that Restart Manager names, or Windows' error 32 (a sharing violation).
; Any other error is a refusal, "access denied" (5) above all: by the file's rights,
; or by a virus scanner that guards it. Then there is no program to close.
Function BirdoInTheWayText
  Exch $0
  ${If} $BirdoFileOpenIn != ""
    StrCpy $0 "$0 is still open in another program ($BirdoFileOpenIn)."
  ${ElseIf} $BirdoFileWhy == "error 32"
    StrCpy $0 "$0 is still in use."
  ${Else}
    StrCpy $0 "Windows does not allow $0 to be replaced ($BirdoFileWhy). A virus scanner may be blocking it."
  ${EndIf}
  Exch $0
FunctionEnd

; Stack in: 1 if each of our files must let itself be renamed or deleted, 0 if
; writing over it is enough. Stack out: "" if they all do, else the first that
; does not. Then $BirdoFileWhy and $BirdoFileOpenIn say more about it.
Function BirdoFileInTheWay
  Exch $0
  Push $1
  Push $2
  Push $3
  Push $4
  ${For} $1 1 ${BIRDO_OUR_FILES}
    Push $1
    Call BirdoOurFile
    Pop $2
    Push "$INSTDIR\$2"
    Call BirdoLookAtFile
    Pop $3
    StrCpy $4 $3 1
    ${If} $4 == "w"
      ${If} $0 = 1
        StrCpy $3 $3 "" 1
      ${Else}
        StrCpy $3 0
      ${EndIf}
    ${EndIf}
    ${If} $3 <> 0
      ${ExitFor}
    ${EndIf}
    StrCpy $2 ""
  ${Next}
  ${If} $2 != ""
    StrCpy $BirdoFileWhy "error $3"
    ; Who has it: a program that this install may not close, or one that it may.
    Push "$INSTDIR\$2"
    Call BirdoExeHolders
    Pop $BirdoFileOpenIn
    ${If} $BirdoFileOpenIn == ""
      StrCpy $BirdoFileOpenIn $BirdoExeOpenIn
    ${EndIf}
    ; .onInstFailed would take that for the exe's.
    StrCpy $BirdoExeOpenIn ""
    ${If} $BirdoFileOpenIn == "${BIRDO_RM_NO_NAME}"
      StrCpy $BirdoFileOpenIn ""
    ${ElseIf} $BirdoFileOpenIn != ""
      StrCpy $BirdoFileWhy "$BirdoFileWhy, open in $BirdoFileOpenIn"
    ${EndIf}
  ${EndIf}
  StrCpy $0 $2
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: what the install does next, for the log; 1 or 0, as above. Stack out:
; "" if no old file is in the way, else which one still is after the whole wait,
; for the window. It waits and logs as BirdoWaitForExe does, within the same 30 s,
; and looks at least once.
Function BirdoWaitForFiles
  Exch $1
  Exch
  Exch $0
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7
  StrCpy $5 ""
  StrCpy $7 ""
  ; $3: what this install has waited so far, counted as 250 ms a look. $6: the same
  ; by the clock.
  IntOp $3 $BirdoInstallWaitedMs + 0
  System::Call 'kernel32::GetTickCount() i .r2'
  IntOp $2 $2 - $3
  ${Do}
    Push $1
    Call BirdoFileInTheWay
    Pop $4
    ${If} $4 != ""
      ${If} $4 != $5
        DetailPrint "Waiting for $4 to be released..."
        StrCpy $5 $4
        StrCpy $7 ""
      ${EndIf}
      ; A look that finds no program does not replace the name that an earlier one
      ; had.
      ${If} $7 == ""
      ${OrIf} $BirdoFileOpenIn != ""
        StrCpy $7 $BirdoFileWhy
      ${EndIf}
    ${EndIf}
    System::Call 'kernel32::GetTickCount() i .r6'
    IntOp $6 $6 - $2
    ${If} $6 < $3
      StrCpy $6 $3
    ${EndIf}
    ${If} $4 == ""
    ${OrIf} $6 >= ${BIRDO_INSTALL_WAIT_MAX_MS}
      ${ExitDo}
    ${EndIf}
    IntOp $3 $3 + 250
    Sleep 250
  ${Loop}
  ; $4: what is in the way now. $5: what was, at the looks before. Both empty: there
  ; was room at once, and there is nothing to log.
  ${If} $5 != ""
    IntOp $2 $6 - $BirdoInstallWaitedMs
    StrCpy $BirdoInstallWaitedMs $6
    ${If} $4 == ""
      StrCpy $3 "released"
    ${Else}
      StrCpy $3 "still held"
      ${If} $BirdoFileOpenIn == ""
      ${AndIf} $BirdoFileWhy != "error 32"
        StrCpy $3 "still refused"
      ${EndIf}
      Push $4
      Call BirdoInTheWayText
      Pop $4
    ${EndIf}
    Push "before $0: waited $2 ms for $5, $7 ($3)"
    Call BirdoLogInstallWait
  ${EndIf}
  StrCpy $0 $4
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Exch
  Pop $1
  Exch $0
FunctionEnd

; Stack in: the name of one of Windows' lists. Stack out: the first of our files
; that it names, else "".
;
; The list is a REG_MULTI_SZ: pairs of a file and its new name, "\??\" before each
; path, and an empty new name for "delete". So it is read by its length, not up to
; the first empty string, and a path of ours counts on either side: a file that
; goes, and one that another file is put over. NSIS cannot read such a value itself.
;
; Before the "\??\" Windows puts marks of its own: "!" if the new name may replace a
; file, and Windows Server 2025 also "*1" (seen in CI on 2026-12-24:
; "*1\??\C:\Program Files\BirdoVPN\resources\xray.exe"). So whatever stands there is
; passed over.
Function BirdoListedForRestart
  Exch $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7
  Push $8
  StrCpy $2 0
  ; HKEY_LOCAL_MACHINE; KEY_READ and KEY_WOW64_64KEY.
  System::Call 'advapi32::RegOpenKeyExW(p 0x80000002, w "SYSTEM\CurrentControlSet\Control\Session Manager", i 0, i 0x20119, *p .r1) i .r6'
  ${If} $6 = 0
    ; First its size, then the list itself. 234: it has grown in between.
    ${Do}
      System::Free $2
      StrCpy $2 0
      System::Call 'advapi32::RegQueryValueExW(p r1, w r0, p 0, p 0, p 0, *i .r3) i .r6'
      ${If} $6 <> 0
        ${ExitDo}
      ${EndIf}
      ; Four bytes more, zeros, end a string that has no end.
      IntOp $4 $3 + 4
      System::Alloc $4
      Pop $2
      System::Call 'advapi32::RegQueryValueExW(p r1, w r0, p 0, p 0, p r2, *i r3r3) i .r6'
    ${LoopWhile} $6 = ${ERROR_MORE_DATA}
    System::Call 'advapi32::RegCloseKey(p r1)'
  ${EndIf}
  ${If} $6 <> 0
  ${AndIf} $6 <> 2
    ; 2: there is no such list, the usual case. Anything else: go on, as every
    ; install did until now.
    Push "Windows' list $0 could not be read, error $6"
    Call BirdoLogInstallWait
  ${EndIf}
  StrCpy $0 ""
  ${If} $6 = 0
  ${AndIf} $2 P<> 0
    ; $7: our folder, with a "\" after it. $8: how long that is.
    Push $INSTDIR
    Call BirdoLongPath
    Pop $7
    StrCpy $7 "$7\"
    StrLen $8 $7
    ; $4: where the next string begins. $3: where the list ends.
    StrCpy $4 $2
    IntOp $3 $3 + $2
    ${DoWhile} $4 P< $3
      System::Call 'kernel32::lstrcpynW(w .r5, p r4, i ${NSIS_MAX_STRLEN})'
      System::Call 'kernel32::lstrlenW(p r4) i .r6'
      IntOp $6 $6 * 2
      IntOp $4 $4 + $6
      IntOp $4 $4 + 2
      ; Where its path begins: after the first "\??\", which stands near the front.
      ${For} $6 4 12
        IntOp $1 $6 - 4
        StrCpy $1 $5 4 $1
        ${If} $1 == "\??\"
          ${ExitFor}
        ${EndIf}
      ${Next}
      ${If} $1 == "\??\"
        ; Its long form, as ours: an MSI writes the short one. A file that is not
        ; there any more has none, but its folder may.
        StrCpy $5 $5 "" $6
        Push $5
        Call BirdoLongPath
        Pop $5
        ${IfNot} ${FileExists} $5
          ${GetParent} $5 $6
          ${GetFileName} $5 $5
          Push $6
          Call BirdoLongPath
          Pop $6
          StrCpy $5 "$6\$5"
        ${EndIf}
        StrCpy $6 $5 $8
        ${If} $6 == $7
          StrCpy $5 $5 "" $8
          ${For} $6 1 ${BIRDO_OUR_FILES}
            Push $6
            Call BirdoOurFile
            Pop $1
            ${If} $1 == $5
              StrCpy $0 $1
            ${EndIf}
          ${Next}
          ${If} $0 != ""
            ${ExitDo}
          ${EndIf}
        ${EndIf}
      ${EndIf}
    ${Loop}
  ${EndIf}
  System::Free $2
  Pop $8
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; Stack in: what the install does next, for the log. Stack out: "" if neither list
; names one of our files, else what to do, for the window.
Function BirdoNeedsRestart
  Exch $0
  Push $1
  Push "PendingFileRenameOperations"
  Call BirdoListedForRestart
  Pop $1
  ${If} $1 == ""
    Push "PendingFileRenameOperations2"
    Call BirdoListedForRestart
    Pop $1
  ${EndIf}
  ${If} $1 != ""
    Push "before $0: Windows removes or replaces $1 at its next start"
    Call BirdoLogInstallWait
    StrCpy $1 "Windows will remove or replace its files at the next start. Restart Windows, then try again."
  ${EndIf}
  StrCpy $0 $1
  Pop $1
  Exch $0
FunctionEnd

; Give each of our files that is there its second name. Stack out: "" if that went,
; or if a file that did not let itself be renamed can be written over. Else the
; file that lets neither happen ($BirdoFileWhy: Windows' error for the renaming).
; Then the others have their own names back.
Function BirdoMoveAside
  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  StrCpy $0 ""
  StrCpy $BirdoAside ""
  StrCpy $BirdoOldUninstaller ""
  ; A new tag each time, so nothing that an earlier install left is in the way.
  System::Call 'kernel32::GetTickCount() i .r3'
  IntFmt $BirdoAsideTag "%08X" $3
  ${For} $1 1 ${BIRDO_OUR_FILES}
    Push $1
    Call BirdoOurFile
    Pop $2
    ${If} ${FileExists} "$INSTDIR\$2"
      ; MoveFileEx, not Rename: it says why it failed. 0: never over another file.
      System::Call 'kernel32::MoveFileExW(w "$INSTDIR\$2", w "$INSTDIR\$2.$BirdoAsideTag.birdo-old", i 0) i .r3 ?e'
      Pop $4
      ${If} $3 <> 0
        StrCpy $BirdoAside "m$BirdoAside"
      ${Else}
        Push "$INSTDIR\$2"
        Call BirdoCanWrite
        Pop $3
        ${If} $3 = 0
          StrCpy $BirdoFileWhy "error $4"
          StrCpy $BirdoFileOpenIn ""
          StrCpy $0 $2
          Call BirdoPutBack
          ${ExitFor}
        ${EndIf}
        StrCpy $BirdoAside "w$BirdoAside"
        ${If} $2 == "uninstall.exe"
          ; The one file that NSIS says nothing about if it cannot write it.
          Push "$INSTDIR\$2"
          Call BirdoFileStamp
          Pop $BirdoOldUninstaller
        ${EndIf}
      ${EndIf}
    ${Else}
      StrCpy $BirdoAside "n$BirdoAside"
    ${EndIf}
  ${Next}
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Exch $0
FunctionEnd

; The install stopped while the old files had their second names. The usual reason:
; Windows did not let NSIS write one of the new ones (AllowSkipFiles, in
; NSIS_HOOK_PREINSTALL). NSIS's own window names that file, but a silent install has
; none, so this writes it down, with Windows' error: the first of our files that is
; not there and cannot be made now either, or that was only to be written over and
; does not let itself be. A virus scanner may forbid a file by its name, for good:
; then every update ends like this, and nothing else says why.
;
; It asks as NSIS does (GENERIC_WRITE, FILE_SHARE_READ), but with 4, OPEN_ALWAYS,
; which empties nothing. What it makes by that it deletes.
Function BirdoNameFailedCopy
  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  StrCpy $0 "stopped"
  ${For} $1 1 ${BIRDO_OUR_FILES}
    Push $1
    Call BirdoOurFile
    Pop $2
    Push "$INSTDIR\$2"
    Call BirdoFileStamp
    Pop $3
    ; "0:0 ": there, but empty.
    StrCpy $4 $3 4
    ${If} $4 == "0:0 "
      StrCpy $4 ""
    ${EndIf}
    ${If} $4 != ""
      ; There. The old one, if it could only be written over ("w").
      StrCpy $4 $BirdoAside 1 -$1
      ${If} $4 == "w"
        StrCpy $4 ""
      ${EndIf}
    ${EndIf}
    ${If} $4 == ""
      System::Call 'kernel32::CreateFileW(w "$INSTDIR\$2", i 0x40000000, i 1, p 0, i 4, i 0, p 0) p .r4 ?e'
      ${If} $4 P= -1
        Pop $4
        StrCpy $0 "could not write $2, error $4"
        ${ExitFor}
      ${EndIf}
      System::Call 'kernel32::CloseHandle(p r4)'
      Pop $4
      ${If} $3 == ""
        Delete "$INSTDIR\$2"
      ${EndIf}
    ${EndIf}
  ${Next}
  Push "while writing the files: $0"
  Call BirdoLogInstallWait
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

; Undo BirdoMoveAside, if there is anything to undo: each old file gets its own
; name back, and what this install has written there goes. Then the old version is
; as it was, the times of its files included, and MR-3026 may start it again.
;
; Not so for a file that could only be written over ("w"): it has no second name and
; stays as this install left it. If that is the exe, xray or wintun, and it has been
; written, BirdoAppStamp differs, and MR-3026 does not start the old version.
;
; What this install has written can be in use already. So it is renamed too, not
; just deleted. What fails is tried again, for 10 s in all. A file that is not back
; by then is named in LastInstallWait; the next install repairs it.
;
; A file that was not there before goes as well, but only if there was an old
; version: what a first install has written stays, as it always did.
Function BirdoPutBack
  Push $0
  Push $1
  Push $2
  Push $3
  Push $4
  Push $5
  StrCpy $0 ""
  ; The tries that are left.
  StrCpy $4 40
  ; The exe's letter, the last one.
  StrCpy $5 $BirdoAside 1 -1
  ${DoWhile} $BirdoAside != ""
    ; The last file first, the exe last: nobody can start half of a version.
    StrLen $1 $BirdoAside
    StrCpy $3 $BirdoAside 1
    StrCpy $BirdoAside $BirdoAside "" 1
    Push $1
    Call BirdoOurFile
    Pop $2
    ${If} $3 == "n"
    ${AndIf} $5 == "n"
      StrCpy $3 "w"
    ${EndIf}
    ${If} $3 != "w"
      ${Do}
        ${If} $3 == "m"
        ${AndIfNot} ${FileExists} "$INSTDIR\$2.$BirdoAsideTag.birdo-old"
          ; Somebody has taken the old file away: what is there now stays.
          StrCpy $3 "x"
        ${Else}
          ${If} ${FileExists} "$INSTDIR\$2"
            Rename "$INSTDIR\$2" "$INSTDIR\$2.$BirdoAsideTag-new.birdo-old"
          ${EndIf}
          ${IfNot} ${FileExists} "$INSTDIR\$2"
            ${If} $3 == "n"
              ${ExitDo}
            ${EndIf}
            Rename "$INSTDIR\$2.$BirdoAsideTag.birdo-old" "$INSTDIR\$2"
            ${If} ${FileExists} "$INSTDIR\$2"
              ${ExitDo}
            ${EndIf}
          ${EndIf}
        ${EndIf}
        ${If} $3 == "x"
        ${OrIf} $4 = 0
          ${If} $0 != ""
            StrCpy $0 "$0, "
          ${EndIf}
          StrCpy $0 "$0$2"
          ${ExitDo}
        ${EndIf}
        IntOp $4 $4 - 1
        Sleep 250
      ${Loop}
      Delete "$INSTDIR\$2.$BirdoAsideTag-new.birdo-old"
    ${EndIf}
  ${Loop}
  ${If} $0 != ""
    Push "could not put back the old $0"
    Call BirdoLogInstallWait
  ${EndIf}
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

; Stack in: what the install does next, for the log; 1 before an old MSI is
; removed, 0 before the copy. Stack out: "" if there is room, else why not, for the
; window. With 0 the old files have stepped aside by then, with 1 it only looks.
Function BirdoMakeRoom
  Exch $1
  Exch
  Exch $0
  Push $2
  Push $0
  Call BirdoNeedsRestart
  Pop $2
  ${If} $2 == ""
    ${Do}
      Push $0
      Push $1
      Call BirdoWaitForFiles
      Pop $2
      ${If} $2 != ""
      ${OrIf} $1 = 1
        ${ExitDo}
      ${EndIf}
      Call BirdoMoveAside
      Pop $2
      ${If} $2 == ""
        ${ExitDo}
      ${EndIf}
      ; Somebody took that file since the look. Look again, while there is time.
      ${If} $BirdoInstallWaitedMs >= ${BIRDO_INSTALL_WAIT_MAX_MS}
        Push "before $0: could not rename $2, $BirdoFileWhy"
        Call BirdoLogInstallWait
        Push $2
        Call BirdoInTheWayText
        Pop $2
        ${ExitDo}
      ${EndIf}
      Sleep 250
      IntOp $BirdoInstallWaitedMs $BirdoInstallWaitedMs + 250
    ${Loop}
  ${EndIf}
  StrCpy $0 $2
  Pop $2
  Exch
  Pop $1
  Exch $0
FunctionEnd

; After the copy. Stack in: the last-write time of the exe that was packed, its
; high and its low half. Stack out: "" if the new version is there, else what is
; wrong, for the window.
;
; NSIS has stopped the install if it could not write the exe or a file in
; resources (AllowSkipFiles, in NSIS_HOOK_PREINSTALL). Not so for uninstall.exe: it
; says nothing then. And a file can be gone again, if a virus scanner takes it.
; Without the exe, without uninstall.exe or without wintun.dll, which every
; connection needs, the old version comes back. The other two are only noted: a
; scanner that always takes xray.exe, which only stealth mode needs, must not keep
; a PC from every later version.
Function BirdoLookAfterCopy
  Exch $1
  Exch
  Exch $0
  Push $2
  Push $3
  Push $4
  Push $5
  Push $6
  Push $7
  StrCpy $7 ""
  ${For} $2 1 ${BIRDO_OUR_FILES}
    Push $2
    Call BirdoOurFile
    Pop $3
    Push "$INSTDIR\$3"
    Call BirdoFileStamp
    Pop $4
    StrCpy $5 ""
    ; "0:0 ": it is there, but empty.
    StrCpy $6 $4 4
    ${If} $4 == ""
    ${OrIf} $6 == "0:0 "
      StrCpy $5 "$3 is missing after the copy. A virus scanner may have removed it."
    ${ElseIf} $2 = 1
      ; Still the old exe? It has the old size and time, and it is not the packed
      ; one: an install of the same version again has them too. NSIS keeps a packed
      ; file's time in steps of 2 s.
      StrLen $6 $4
      StrCpy $6 $BirdoOldApp $6
      ${If} $6 == $4
        GetFileTime "$INSTDIR\$3" $4 $6
        System::Call '*(i r1, i r0, i r6, i r4) p .r4'
        System::Call '*$4(l .r5, l .r6)'
        System::Free $4
        System::Int64Op $5 - $6
        Pop $6
        StrCpy $5 ""
        ${If} $6 L> 20000000
        ${OrIf} $6 L< -20000000
          StrCpy $5 "$3 could not be replaced."
        ${EndIf}
      ${EndIf}
    ${ElseIf} $3 == "uninstall.exe"
    ${AndIf} $4 == $BirdoOldUninstaller
      StrCpy $5 "$3 could not be replaced."
    ${EndIf}
    ${If} $5 != ""
      Push "after writing the files: $5"
      Call BirdoLogInstallWait
      ${If} $3 != "resources\xray.exe"
      ${AndIf} $3 != "resources\THIRD-PARTY-NOTICES.txt"
        StrCpy $7 $5
        ${ExitFor}
      ${EndIf}
    ${EndIf}
  ${Next}
  StrCpy $0 $7
  Pop $7
  Pop $6
  Pop $5
  Pop $4
  Pop $3
  Pop $2
  Exch
  Pop $1
  Exch $0
FunctionEnd

; The new version is in, or BirdoVPN goes: the second names go too, also those that
; an earlier install had to leave because the file was in use. One that still is
; stays until the next time.
!macro BIRDO_DELETE_ASIDE
  Delete "$INSTDIR\*.birdo-old"
  Delete "$INSTDIR\resources\*.birdo-old"
!macroend

; Stop this install, with ${why} in its window. An in-app update starts BirdoVPN
; again first (MR-3026, as BIRDO_WAIT_FOR_EXE does): its window waits for a click.
!macro BIRDO_STOP_INSTALL why
  ${If} $UpdateMode = 1
    Call :birdo_update_failed
    Abort "BirdoVPN was not updated: ${why}"
  ${EndIf}
  Abort "BirdoVPN was not installed: ${why}"
!macroend

; An install that stops after the old MSI was removed, because somebody took one of
; its files in that moment, leaves no BirdoVPN at all.
!define BIRDO_OLD_VERSION_GONE_TEXT "The old version of BirdoVPN was removed, but Windows still has one of its files in use, so the new one could not be installed. Restart Windows, then run this setup again."

; MR-3026: the step before $INSTDIR changes, for NSIS_HOOK_PREINSTALL. Waits for
; the exe (MR-3027). If it is still held, the template's check would stop the
; install now, and its window would keep the user waiting: an in-app update has
; closed BirdoVPN, the VPN and the kill switch with it, and .onInstFailed runs
; only when that window is closed. So an in-app update starts BirdoVPN again and
; stops here, before the window says so. Every other install goes on to the
; template's check, as before.
!macro BIRDO_WAIT_FOR_EXE next
  Push "${next}"
  Call BirdoWaitForExe
  Pop $0
  ${If} $0 != ""
  ${AndIf} $UpdateMode = 1
    Call :birdo_update_failed
    Abort "BirdoVPN was not updated: ${BIRDO_MAIN_EXE} is still open in another program ($0)."
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; The literals above must be the template's, or the adoption writes a key
  ; nothing reads: fail the build instead (REVIEW-WIN2-017: the parent key
  ; too, which BirdoForgetAdoptedRecord removes).
  !if "${BIRDO_MANUPRODUCTKEY}" != "${MANUPRODUCTKEY}"
    !error "nsis-hooks.nsh: BIRDO_MANUPRODUCTKEY is not Software\<bundle.publisher>\<productName>"
  !endif
  !if "${BIRDO_MANUKEY}" != "${MANUKEY}"
    !error "nsis-hooks.nsh: BIRDO_MANUKEY is not Software\<bundle.publisher>"
  !endif
  !if "${PRODUCTNAME}" != "BirdoVPN"
    !error "nsis-hooks.nsh: the D8 migration assumes productName BirdoVPN"
  !endif
  !if "${INSTALLMODE}" != "perMachine"
    !error "nsis-hooks.nsh: the machine records are written to HKLM; installMode must be perMachine"
  !endif
  !if "${BIRDO_MAIN_EXE}" != "${MAINBINARYNAME}.exe"
    !error "nsis-hooks.nsh: BIRDO_MAIN_EXE is not <mainBinaryName>.exe"
  !endif

  ; MR-3026: what a failed in-app update must do, once: leave the note for the
  ; app, and start the installed BirdoVPN again. It is code of this section,
  ; called by its address, because .onInstFailed is parsed before the template
  ; has defined any of the names used here.
  ;
  ; It starts only the version that this install found, and only while its exe,
  ; xray and wintun are still exactly as they were: not a half-written one, not
  ; the new one of an install that stopped later, not a mix of both, and none once
  ; the old MSI is being removed. Then the note is all it leaves, and the app says
  ; so when the user opens it. Nothing here makes the app try the update again:
  ; that takes a click (session/updater.ts).
  ;
  ; If BirdoVPN is running by now, it leaves no note and starts nothing. The user
  ; can open it while this waits, or before closing the installer's window. It
  ; has then started without the note, and has left the session that the update
  ; ended for the start after an update (commands/update_resume.rs). A second
  ; start would only be turned away, and the note would wait for a later start,
  ; which has nothing to do with this update. "Running" means running in this
  ; Windows session: there BirdoVPN's single-instance plugin
  ; holds a mutex named "<bundle id>-sim" (tauri-plugin-single-instance; its
  ; version is pinned in src-tauri/src/vpn/mod.rs). A program that only has the
  ; file open holds none, nor does a process that only has the exe's name, and
  ; BirdoVPN in another session holds it in that session's own namespace. If
  ; Windows refuses access to the mutex, it is there all the same.
  ;
  ; What it did is the last line of LastInstallWait, in all three cases.
  ;
  ; Only for an in-app update that asked for the restart (/UPDATE and /R, as the
  ; updater passes them): after an administrator's own silent run nothing is
  ; started. It is the template's own call after a successful update
  ; (.onInstSuccess), with the arguments that BirdoVPN was running with, so a
  ; failed update starts BirdoVPN exactly as a successful one does. (The call
  ; tries the signed-in user's own rights first. BirdoVPN needs an
  ; administrator's, so Windows refuses that, and the plugin then starts it
  ; with this installer's, as it does after every update.)
  ; scripts/ci/check-generated-nsis.sh compares the two calls.
  Goto birdo_update_failed_end
  birdo_update_failed:
    StrCpy $BirdoUpdateFailed ""
    Push $R0
    ${GetOptions} $CMDLINE "/R" $R0
    ${IfNot} ${Errors}
    ${AndIf} $UpdateMode = 1
      ; 0x00100000: SYNCHRONIZE, the least a handle can ask for. ?e: the last
      ; error, 5 for access denied.
      Push $R1
      System::Call 'kernel32::OpenMutexW(i 0x00100000, i 0, w "${BUNDLEID}-sim") p .R0 ?e'
      Pop $R1
      ${If} $R0 P<> 0
        System::Call 'kernel32::CloseHandle(p R0)'
        StrCpy $R1 "running"
      ${ElseIf} $R1 = 5
        StrCpy $R1 "running"
      ${EndIf}
      ${If} $R1 == "running"
        StrCpy $R0 "BirdoVPN is already running"
      ${Else}
        WriteRegStr HKLM "${BIRDO_STATE_KEY}" "${BIRDO_UPDATE_FAILED_VALUE}" "${VERSION}"
        Call BirdoAppStamp
        Pop $R0
        ${If} $R0 != ""
        ${AndIf} $R0 == $BirdoOldApp
          DetailPrint "The update was not installed. Starting BirdoVPN again..."
          ${GetOptions} $CMDLINE "/ARGS" $R0
          nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" "$R0"
          Pop $R0
          StrCpy $R0 "starting BirdoVPN gave $R0 (0: started)"
        ${Else}
          StrCpy $R0 "BirdoVPN not started, its files are not as they were"
        ${EndIf}
      ${EndIf}
      Pop $R1
      Push "after the failed update: $R0"
      Call BirdoLogInstallWait
    ${EndIf}
    Pop $R0
    Return
  birdo_update_failed_end:

  ; The template already created the folder it had chosen (SetOutPath before
  ; this hook); the adoption may move $INSTDIR to the old install's.
  StrCpy $BirdoOutPathBeforeAdoption $INSTDIR
  Call BirdoAdoptLegacyRecord
  SetOutPath $INSTDIR
  ; REVIEW-WIN2-015: a silent upgrade of a custom-folder install left that
  ; first folder behind, empty. RMDir without /r removes it only if it IS
  ; empty, and only now: it was the working directory until SetOutPath.
  ${If} $INSTDIR != $BirdoOutPathBeforeAdoption
    RMDir $BirdoOutPathBeforeAdoption
  ${EndIf}

  ; MR-3026: $INSTDIR is final, and nothing in it has been changed yet.
  Call BirdoAppStamp
  Pop $BirdoOldApp
  GetLabelAddress $BirdoUpdateFailed birdo_update_failed

  ; WIN2-012 (above): an MSI-era install goes before any file of ours is
  ; laid down. When there is none (the usual case), this is a no-op.
  Push 0
  Call BirdoMsiEraEntries
  Pop $0
  ${If} $0 > 0
    ; R1: an MSI-era install is from long before #287.
    StrCpy $BirdoLegacyUpgrade 1
    ; Its exe sits at our exe's path. Stop it the way the template does right
    ; after this hook, so that msiexec finds nothing in use. MR-3027: wait for
    ; the exe first. If it is still held after that, this stops the install
    ; here, with the MSI still in place.
    !insertmacro BIRDO_WAIT_FOR_EXE "removing the old MSI"
    !insertmacro BIRDO_STOP_APP_IF_RUNNING
    Call BirdoEndOurXray
    ; MR-3479 (above): and each of our files must let itself be removed, or this
    ; stops the install here, with the MSI still in place.
    Push "removing the old MSI"
    Push 1
    Call BirdoMakeRoom
    Pop $0
    ${If} $0 != ""
      !insertmacro BIRDO_STOP_INSTALL $0
    ${EndIf}
    ; MR-3026: from here on the old version may be incomplete, even where its exe
    ; is still there: do not start it again.
    StrCpy $BirdoOldApp ""
    ; Not from inside the folder that the MSI's uninstall may remove.
    SetOutPath $TEMP
    Push 1
    Call BirdoMsiEraEntries
    Pop $0
    SetOutPath $INSTDIR
    ; The MSI took its Start-menu and desktop shortcuts with it. Let the
    ; template re-create them, even on an in-app update (/UPDATE): that is
    ; the template's own rule after a WiX migration.
    ${If} $BirdoMsiEraRemoved = 1
      StrCpy $WixMode 1
    ${EndIf}
  ${EndIf}

  ; MR-3027 (above): wait for the exe, then the template's check. The template
  ; makes it right after this hook, but by then the exe has its second name, and a
  ; BirdoVPN that runs could not be found by it any more (MR-3479). Its own check
  ; then has nothing left to do. MR-3664: BirdoVPN has to be closed before its
  ; xray.exe is looked for: 1.4.45 leaves it behind only when it ends.
  !insertmacro BIRDO_WAIT_FOR_EXE "copying the files"
  !insertmacro BIRDO_STOP_APP_IF_RUNNING
  Call BirdoEndOurXray

  ; MR-3479 (above): last, room for the new files. The template writes them next.
  Push "writing the files"
  Push 0
  Call BirdoMakeRoom
  Pop $0
  ${If} $0 != ""
    ${If} $BirdoMsiEraRemoved = 1
      MessageBox MB_OK|MB_ICONEXCLAMATION "${BIRDO_OLD_VERSION_GONE_TEXT}" /SD IDOK
    ${EndIf}
    !insertmacro BIRDO_STOP_INSTALL $0
  ${EndIf}
  ; Still, if one of them cannot be written, the install stops: no "Ignore" any
  ; more, and exit code 2 from a silent install. .onInstFailed says which one it
  ; was, and puts the old files back. For the template's files only:
  ; NSIS_HOOK_POSTINSTALL ends it.
  AllowSkipFiles off
!macroend

!macro NSIS_HOOK_POSTINSTALL
  AllowSkipFiles on
  ; MR-3479 (above): is the new version there? If not, the old one comes back, with
  ; its number: the template has already written the new one into the entry.
  GetFileTimeLocal "${MAINBINARYSRCPATH}" $0 $1
  Push $0
  Push $1
  Call BirdoLookAfterCopy
  Pop $0
  ${If} $0 != ""
    Call BirdoPutBack
    Call BirdoAppStamp
    Pop $1
    ${If} $1 != ""
    ${AndIf} $1 == $BirdoOldApp
    ${AndIf} $BirdoPriorVersion != ""
      WriteRegStr HKLM "${BIRDO_UNINSTALL_ROOT}\BirdoVPN" "DisplayVersion" $BirdoPriorVersion
    ${EndIf}
    !insertmacro BIRDO_STOP_INSTALL $0
  ${EndIf}
  StrCpy $BirdoAside ""
  !insertmacro BIRDO_DELETE_ASIDE
  ; MR-3026: this install went in, so a note of an earlier one that did not is
  ; out of date, and nothing after this may leave one.
  StrCpy $BirdoUpdateFailed ""
  DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_UPDATE_FAILED_VALUE}"
  ; MR-3065 (above): an MSI-era install that could not be removed is recorded
  ; and said, never passed over as a success. One that went deletes the record.
  ${If} $BirdoOldVersionLeft != ""
    WriteRegStr HKLM "${BIRDO_STATE_KEY}" "${BIRDO_OLD_VERSION_LEFT_VALUE}" $BirdoOldVersionLeft
    ${If} $UpdateMode = 1
      WriteRegDWORD HKLM "${BIRDO_STATE_KEY}" "${BIRDO_OLD_VERSION_NOTICE_VALUE}" 1
    ${Else}
      DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_OLD_VERSION_NOTICE_VALUE}"
    ${EndIf}
    ${If} ${Silent}
    ${OrIf} $PassiveMode = 1
      SetErrorLevel 3
    ${ElseIf} $UpdateMode <> 1
      MessageBox MB_OK|MB_ICONEXCLAMATION `${BIRDO_OLD_VERSION_LEFT_TEXT}` /SD IDOK
    ${EndIf}
  ${Else}
    DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_OLD_VERSION_LEFT_VALUE}"
    DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_OLD_VERSION_NOTICE_VALUE}"
  ${EndIf}
  ; Installed: the record lives under the new publisher. The old one is
  ; MIRRORED, not dropped (REVIEW-WIN2-013): a rollback to 1.4.45 or older —
  ; whose installer reads only that key to find this install for its forced
  ; "uninstall before installing" (downgrades are not allowed in place) —
  ; otherwise ran our uninstaller with an EMPTY `_?=`. Rewritten on every
  ; install, so it follows the folder; the uninstaller drops it. Keep it for
  ; as long as a rollback to a pre-D8 build is supported.
  WriteRegStr HKLM "${BIRDO_LEGACY_MANUPRODUCTKEY}" "" $INSTDIR
  !insertmacro BIRDO_DROP_LEGACY_LANGUAGE
  ; R1: this install replaced a pre-#287 one (see BirdoNotePriorInstall): its
  ; first start may migrate what that install left in the user's reach. Not
  ; written for a fresh install, or over a post-#287 one.
  ${If} $BirdoLegacyUpgrade = 1
    WriteRegDWORD HKLM "${BIRDO_STATE_KEY}" "${BIRDO_LEGACY_UPGRADE_VALUE}" 1
  ${EndIf}
  ; 1.4.46 and older installed resources\.gitkeep, which bundle.resources'
  ; "resources/*" glob matched; #256 stopped shipping it. The uninstaller
  ; deletes only the files it ships, so after an upgrade that file used to
  ; keep resources\ and the install folder behind for good. CI caught it:
  ; nsis-msi-era-upgrade.ps1, phase B, upgrades over v1.4.46.
  Delete "$INSTDIR\resources\.gitkeep"
  ; WIN2-012: when msiexec answered 3010, Modern UI's finish page shows the
  ; restart choice INSTEAD of the template's "Create desktop shortcut"
  ; checkbox (MUI_FINISHPAGE_SHOWREADME, its only GUI path to that
  ; shortcut), and the MSI took its own desktop shortcut with it: a GUI
  ; install ended with none. Silent and passive installs skip that page, and
  ; the template has already made theirs, just before this hook.
  ${If} ${RebootFlag}
  ${AndIf} $BirdoMsiEraRemoved = 1
  ${AndIf} $PassiveMode <> 1
  ${AndIfNot} ${Silent}
    Call CreateOrUpdateDesktopShortcut
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; MR-3050: the check in the macro below asks once which programs have the exe
  ; open, and if one of them cannot be closed it stops the uninstall: exit code 2,
  ; with nothing said in a silent one. So wait for such a program first, 30 s at
  ; most, as an install does (MR-3027, above). If it still has the exe then, the
  ; check stops the uninstall as before. Nothing has been changed by then, and
  ; LastInstallWait says which program it was.
  Push "uninstalling"
  Call un.BirdoWaitForExe
  ; Its answer, who still has the exe, is not needed here: the check asks again.
  ; Exch and Pop take it off the stack and leave $0 as it was.
  Exch $0
  Pop $0

  ; REVIEW-WIN2-008: stop a running BirdoVPN FIRST. The template does it only
  ; AFTER this hook, so the reconcile below used to run beside a live
  ; session: it deleted the routes the session had just journaled (the
  ; relay's traffic then fell into the /1 routes and the tunnel died) and
  ; rewrote the journal — and a Cancel on the template's "BirdoVPN is
  ; running" prompt then left that session broken, its routes forgotten.
  ; Stopping the app first leaves only what a stopped app left behind, which
  ; is what the reconcile is for. (The template's own check, after this
  ; hook, then finds nothing.) The template's macro, called exactly as the
  ; template calls it: see BIRDO_STOP_APP_IF_RUNNING.
  !insertmacro BIRDO_STOP_APP_IF_RUNNING

  ; W1-008: put back what a BirdoVPN that was killed rather than quit left
  ; behind — DNS an OLDER version parked on the physical adapters, routes a
  ; crash stranded — BEFORE anything is deleted. The exe is the only program
  ; that can, and $APPDATA\BirdoVPN\dns-restore.json is the only record of the
  ; user's own resolvers; uninstalling first used to strand the machine with
  ; no DNS for good. `--reconcile-and-exit` (main.rs) does that and exits
  ; before any window, tray or single-instance check.
  ;
  ; The uninstaller is elevated (per-machine install), so the
  ; requireAdministrator exe starts without a prompt. The hook and the flag
  ; ship in the same build, so an older uninstaller never runs a newer flag.
  ;
  ; REVIEW-WIN2-019: bounded. An exe that ignores the flag (a stale binary
  ; left by a file error) would start the full app and hold the uninstall
  ; until someone quit it; nsExec gives up after 60 s without output (the
  ; reconcile logs as it goes) and the template's check that follows stops
  ; whatever is still running. A reconcile cut short keeps its record (I5).
  nsExec::Exec /TIMEOUT=60000 '"$INSTDIR\${MAINBINARYNAME}.exe" --reconcile-and-exit'
  Pop $0

  ; R2 (#287 follow-up L2): the admin-only %ProgramData%\BirdoVPN keeps what
  ; the uninstall must leave — the accounts' settings keys (without them a
  ; reinstall can no longer verify, so quarantines, that account's
  ; settings.json) and the per-account migration markers (which keep the old
  ; %APPDATA% sources closed for good) — and what it should not: the in-app
  ; updater's installer in updates\, and the squatted folders the app moved
  ; aside (BirdoVPN.untrusted-*). `--remove-leftovers-and-exit` removes those
  ; two and nothing else; with "Delete this user's app data" ticked, also the
  ; accounts' ML-KEM keys (pq-<SID>.bin, which R4 moved there from
  ; $LOCALAPPDATA\BirdoVPN: D-23 below) and the uninstalling account's own
  ; settings key (settings-hmac-<SID>.key, AUD-DESK-19), whose settings.json
  ; goes with its folders. Other accounts' settings keys stay. The exe does
  ; it, not NSIS: the set-aside folders are a user's, who can plant
  ; junctions in them, and NSIS's recursive delete follows junctions
  ; (checked with NSIS 3.11).
  ; Bounded like the reconcile; a real uninstall only (an in-place update
  ; keeps everything).
  ;
  ; D6c HIGH: with "Delete this user's app data" ticked, the exe ALSO removes
  ; the per-user folders (the BirdoVPN data folder — keeping dns-restore.json* —
  ; the local data and crash folders, and the two identifier folders the
  ; template would) without following links. The template's own recursive
  ; delete, and this hook's former one, followed junctions in those
  ; user-controlled folders, so an elevated uninstall could delete files
  ; anywhere on the machine.
  ${If} $UpdateMode <> 1
    ${If} $DeleteAppDataCheckboxState = 1
      StrCpy $1 " --with-app-data"
    ${Else}
      StrCpy $1 ""
    ${EndIf}
    nsExec::Exec /TIMEOUT=60000 '"$INSTDIR\${MAINBINARYNAME}.exe" --remove-leftovers-and-exit$1'
    Pop $0
  ${EndIf}

  ; D6c HIGH: save the choice, then neutralise the template's own
  ; "$DeleteAppDataCheckboxState = 1" block (installer.nsi), which runs after
  ; this hook and before NSIS_HOOK_POSTUNINSTALL and would `RmDir /r` the two
  ; identifier folders following any junction planted in them. Clearing the
  ; folders here first and letting it run is not enough — a junction can be
  ; re-planted between this hook and that block — so the block must not run at
  ; all. NSIS_HOOK_POSTUNINSTALL does the registry/credential cleanup that
  ; block also did, under the saved value.
  StrCpy $BirdoDeleteAppData $DeleteAppDataCheckboxState
  StrCpy $DeleteAppDataCheckboxState 0

  ; MR-2606: the template deletes the exe straight after this hook, once, and
  ; a Delete of a held file fails without a word. The two runs above have just
  ; ended, and the exe can stay held for a moment after (see
  ; un.BirdoDeleteWhenFree), so delete it here, retrying while it is held.
  Push "$INSTDIR\${MAINBINARYNAME}.exe"
  Call un.BirdoDeleteWhenFree

  ; MR-3479: second names that an install had to leave. The template deletes only
  ; the files that it knows, and one of these would keep the folder.
  !insertmacro BIRDO_DELETE_ASIDE
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Remove the launch-at-login task, if the user had it enabled — but not on
  ; an in-place update, which keeps everything (the template's own rule for
  ; the app data). (A GUI upgrade runs the OLD uninstaller without /UPDATE;
  ; the app re-creates the task at its next start, REVIEW-WIN2-011.)
  ${If} $UpdateMode <> 1
    nsExec::Exec 'schtasks /Delete /F /TN "BirdoVPN Launch At Login"'
    Pop $0
  ${EndIf}
  ; Remove the legacy Run-key entry older builds wrote via tauri-plugin-autostart
  ; (it never worked — Windows refuses to launch elevated binaries from Run).
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "BirdoVPN"
  ; D8: the old publisher's record (the mirror NSIS_HOOK_POSTINSTALL keeps).
  !insertmacro BIRDO_DROP_LEGACY_PUBLISHER_RECORD
  ; R1: a legacy-upgrade marker the app never consumed (not started since the
  ; upgrade) must not outlive the install: a later FRESH install would find
  ; it. The value only — the key keeps ProtectedStateDir, the record of where
  ; the admin-only state lives. (A reinstall's "uninstall before installing"
  ; puts it back: BirdoNotePriorInstall read it first.)
  ${If} $UpdateMode <> 1
    DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_LEGACY_UPGRADE_VALUE}"
    DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_INSTALL_WAIT_VALUE}"
    DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_UPDATE_FAILED_VALUE}"
    DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_OLD_VERSION_LEFT_VALUE}"
    DeleteRegValue HKLM "${BIRDO_STATE_KEY}" "${BIRDO_OLD_VERSION_NOTICE_VALUE}"
  ${EndIf}

  ; D-23 (audit 2026-09-29): "Delete the application data".
  ;
  ; The FOLDERS are now removed by the exe in NSIS_HOOK_PREUNINSTALL
  ; (`--remove-leftovers-and-exit --with-app-data`, D6c HIGH): $APPDATA\BirdoVPN
  ; (logs; keeping dns-restore.json* — W1-008), $LOCALAPPDATA\BirdoVPN
  ; (device_id; pre-R4 birdo_pq_v1.bin), $LOCALAPPDATA\Birdo VPN (crash files),
  ; the admin-only accounts' ML-KEM keys, this account's admin-only settings
  ; key (AUD-DESK-19), and the two identifier folders the template itself
  ; used to delete. Only the uninstalling account's data: the folders, tokens
  ; and settings key of the machine's other Windows accounts stay (the
  ; owner's choice, 2026-11-13; the checkbox says "this user's"). The exe never follows a link; NSIS's
  ; `RMDir /r` does, which elevated over a user's folders could delete files
  ; anywhere on the machine. The template's own app-data block is suppressed
  ; (PREUNINSTALL zeroed $DeleteAppDataCheckboxState), so what remains here is
  ; the NON-folder cleanup that block also did, under the saved choice
  ; ($BirdoDeleteAppData) and never on an in-place update (/UPDATE):
  ;   - the Credential Manager entries (access/refresh tokens, the settings
  ;     HMAC key off macOS/Linux history, the biometric flag — keyring targets
  ;     "<name>.BirdoVPN");
  ;   - the install records the template cleared: HKLM\${MANUPRODUCTKEY} and the
  ;     HKCU "Installer Language" (SHCTX was HKLM here, perMachine).
  ;
  ; Not removed: the Wintun driver/adapter (shared, system-wide).
  ${If} $BirdoDeleteAppData = 1
  ${AndIf} $UpdateMode <> 1
    ; CredDeleteW(target, CRED_TYPE_GENERIC = 1, 0). A missing entry just
    ; returns FALSE; there is nothing to handle.
    System::Call 'advapi32::CredDeleteW(w "access_token.BirdoVPN", i 1, i 0) i .r0'
    System::Call 'advapi32::CredDeleteW(w "refresh_token.BirdoVPN", i 1, i 0) i .r0'
    System::Call 'advapi32::CredDeleteW(w "settings_hmac_key.BirdoVPN", i 1, i 0) i .r0'
    System::Call 'advapi32::CredDeleteW(w "biometric_lock_enabled.BirdoVPN", i 1, i 0) i .r0'
    ; The install records the suppressed template block would have cleared.
    ; Explicit HKLM/HKCU, not SHCTX (REVIEW-WIN2-016): the template may have
    ; switched SHCTX to the current user by now.
    DeleteRegKey HKLM "${BIRDO_MANUPRODUCTKEY}"
    DeleteRegKey /ifempty HKLM "${BIRDO_MANUKEY}"
    DeleteRegValue HKCU "${BIRDO_MANUPRODUCTKEY}" "Installer Language"
    DeleteRegKey /ifempty HKCU "${BIRDO_MANUPRODUCTKEY}"
    DeleteRegKey /ifempty HKCU "${BIRDO_MANUKEY}"
  ${EndIf}
!macroend

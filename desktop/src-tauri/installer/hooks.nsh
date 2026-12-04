!macro NSIS_HOOK_PREINSTALL
  ${GetOptions} $CMDLINE "/VDPIPARENT=" $0
  ${IfNot} ${Errors}
    ${If} $UpdateMode != 1
      Abort "Invalid vdpi Desktop update request."
    ${EndIf}
    ; Wait for Desktop to release the files before Tauri's running-app check.
    System::Call 'kernel32::OpenProcess(i 0x00100000, i 0, i r0) p .r1 ?e'
    Pop $2
    ${If} $1 P<> 0
      System::Call 'kernel32::WaitForSingleObject(p r1, i 15000) i .r2'
      System::Call 'kernel32::CloseHandle(p r1)'
      ${If} $2 != 0
        Abort "vdpi Desktop did not close. Exit it and retry the update."
      ${EndIf}
    ${ElseIf} $2 != 87
      ; ERROR_INVALID_PARAMETER is returned if the parent no longer exists.
      Abort "Setup could not wait for vdpi Desktop. Exit it and retry the update."
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode != 1
    ${IfNot} ${FileExists} "$INSTDIR\vdpi.exe"
      Abort "The vdpi cleanup tool is missing. Reinstall vdpi Desktop, then retry uninstall."
    ${EndIf}

    ; Do not force-close a live temporary engine or run a cleanup while it holds a driver.
    !insertmacro RestartManager_StartSession $R0
    ${If} $R0 == ""
      Abort "Setup could not check for running vdpi processes. Retry uninstall."
    ${EndIf}
    !insertmacro RestartManager_RegisterFile $R0 "$INSTDIR\${MAINBINARYNAME}.exe"
    ${If} $0 = 0
      !insertmacro RestartManager_RegisterFile $R0 "$INSTDIR\vdpi.exe"
    ${EndIf}
    ${If} $0 = 0
      System::Call 'RSTRTMGR::RmGetList(p R0, *i .r1, *i .r2, p 0, *i .r3) i .r0'
      ${If} $0 = ${ERROR_MORE_DATA}
      ${AndIf} $3 = 0
        DetailPrint "Closing running vdpi processes..."
        System::Call 'RSTRTMGR::RmShutdown(p R0, i 0, p 0) i .r0'
        ${If} $0 = 0
          System::Call 'RSTRTMGR::RmGetList(p R0, *i .r1, *i .r2, p 0, *i .r3) i .r0'
        ${EndIf}
      ${EndIf}
    ${EndIf}
    Push $0
    !insertmacro RestartManager_EndSession $R0
    Pop $0
    ${If} $0 = ${ERROR_MORE_DATA}
      Abort "Exit vdpi Desktop from the tray and stop any vdpi command-line session before uninstalling."
    ${ElseIf} $0 != 0
      Abort "Setup could not check for running vdpi processes. Retry uninstall."
    ${EndIf}

    ClearErrors
    nsExec::ExecToStack '"$INSTDIR\vdpi.exe" --internal-windows-setup-cleanup'
    Pop $0
    Pop $1
    ${If} $0 == 23
      DetailPrint $1
      Abort "WinDivert cleanup is not complete. Restart Windows, then retry uninstall before starting Packet Mode again."
    ${ElseIf} $0 != 0
      DetailPrint $1
      Abort "vdpi runtime cleanup did not complete. The app was not removed. Check the details, then retry uninstall."
    ${EndIf}
  ${EndIf}
!macroend

#!/bin/zsh -f

controller=/Library/OpenConnectPF/vpn-auto
service=local.OpenConnectPF.auto
service_plist=/Library/LaunchDaemons/$service.plist
off_done='VPN and kill switch off.'
off_done_legacy='Рабочий VPN и его PF выключены. Можно запустить личный VPN.'
off_partial='VPN and kill switch off. Network cleanup could not be verified.'
cleanup_deferred='VPN network cleanup could not be verified. The work VPN process is still loaded.'
cleanup_done='VPN network records cleared.'
cleanup_incomplete='VPN and kill switch off. Network cleanup incomplete.'

usage() {
    /bin/cat <<'EOF'
Usage: work-vpn [on|off|status]

  on      Default. Enable the VPN and autostart.
  off     Disable the VPN, kill switch, and autostart.
  status  Show the VPN and kill switch status.
EOF
}

has_line() {
    [[ $'\n'"$1"$'\n' == *$'\n'"$2"$'\n'* ]]
}

format_feedback() {
    local line
    local off_confirmed=0
    if has_line "$1" "$off_done" || has_line "$1" "$off_done_legacy"; then
        off_confirmed=1
    fi

    while IFS= read -r line; do
        # Keep the public CLI independent of the installed controller's language.
        case "$line" in
            'Корпоративный туннель подключён, PF включён.') line='Connected. Kill switch on.' ;;
            'PF включён. Служба ожидает корпоративный туннель.') line='Waiting for VPN. Direct internet access blocked.' ;;
            'Рабочий VPN выключен.') line='VPN off.' ;;
            'Рабочий режим уже включён.') line='VPN already enabled.' ;;
            'Рабочий режим включён. Служба подключается к корпоративному VPN.') line='Connecting to VPN…' ;;
            "$off_done_legacy") line=$off_done ;;
            "$off_partial") line=$cleanup_incomplete ;;
            "$cleanup_done") (( off_confirmed )) && continue ;;
            "$cleanup_deferred") line='VPN service still loaded. Network cleanup skipped.' ;;
            'Служба пока не смогла подтвердить правила PF.') line='Kill switch state unknown.' ;;
            'Служба сообщила об ошибке OpenConnect.') line='OpenConnect error.' ;;
            'Не удалось завершить операцию OpenConnect/PF.') line='VPN operation failed.' ;;
            'Запусти команду через sudo.') line='Administrator privileges required.' ;;
            'Рабочий каталог OpenConnectPF не подтверждён.') line='VPN installation check failed.' ;;
            'Служба ещё не настроена.') line='VPN is not configured.' ;;
            'В каталоге LaunchDaemons есть другая служба с таким именем.'|'Системный файл службы не совпадает с установленным.') line='VPN service configuration mismatch.' ;;
            'Не удалось остановить службу. Рабочий PF остаётся включённым.') line='VPN stop failed. Kill switch on.' ;;
            'Откат не завершён. Повтори команду off.') line='Kill switch shutdown incomplete. Run work-vpn off again.' ;;
        esac
        printf '%s\n' "$line"
    done <<< "$1"
    return 0
}

lock_vpn_change() {
    local temp_dir lock_file
    temp_dir=$(/usr/bin/getconf DARWIN_USER_TEMP_DIR) || return 1
    [[ -n "$temp_dir" ]] || return 1
    lock_file=${temp_dir%/}/work-vpn.lock
    zmodload zsh/system && (umask 077; : >> "$lock_file") &&
        zsystem flock -t 15 "$lock_file"
}

finish_off_cleanup() {
    local attempt service_info retry_output retry_result retries=0
    # The first off removed autostart. Wait for launchd to finish unloading the job.
    for (( attempt = 0; attempt < 20; attempt++ )); do
        if [[ ! -e "$service_plist" && ! -L "$service_plist" ]] &&
            ! service_info=$(/bin/launchctl print "system/$service" 2>&1) &&
            has_line "$service_info" "Could not find service \"$service\" in domain for system"; then
            retry_result=0
            retry_output=$(/usr/bin/sudo -n -- "$controller" off 2>&1) || retry_result=$?
            (( retries++ ))
            if ! has_line "$retry_output" "$cleanup_deferred" || (( retries == 3 )); then
                break
            fi
        fi
        /bin/sleep 0.5
    done
    if (( attempt == 20 )) || has_line "$retry_output" "$cleanup_deferred"; then
        printf '%s\n' "$cleanup_incomplete" >&2
        return 1
    fi

    if (( retry_result == 0 )) && ! has_line "$retry_output" "$off_partial" &&
        { has_line "$retry_output" "$off_done" || has_line "$retry_output" "$off_done_legacy" ||
          has_line "$retry_output" "$cleanup_done"; }; then
        printf '%s\n' "$off_done"
        return 0
    fi

    if has_line "$retry_output" 'sudo: a password is required'; then
        printf '%s\n' 'VPN and kill switch off. Network cleanup needs sudo.' >&2
    elif (( retry_result != 0 )) && [[ -n "$retry_output" ]] &&
        ! has_line "$retry_output" "$off_partial" && ! has_line "$retry_output" "$off_done" &&
        ! has_line "$retry_output" "$off_done_legacy" && ! has_line "$retry_output" "$cleanup_done"; then
        format_feedback "$retry_output" >&2
        return "$retry_result"
    else
        printf '%s\n' "$cleanup_incomplete" >&2
    fi
    return 1
}

if (( $# > 1 )); then
    usage >&2
    exit 2
fi

action=${1-on}
case "$action" in
    on|off|status)
        # Serialize on/off through cleanup so a concurrent on cannot be undone by the retry.
        if [[ "$action" != status ]] && ! lock_vpn_change 2>/dev/null; then
            printf '%s\n' 'VPN command lock unavailable.' >&2
            exit 1
        fi

        result=0
        output=$(/usr/bin/sudo -- "$controller" "$action" 2>&1) || result=$?
        if [[ "$action" == off ]]; then
            if has_line "$output" "$off_partial" && has_line "$output" "$cleanup_deferred"; then
                finish_off_cleanup
                exit $?
            fi
            if (( result == 0 )) && { has_line "$output" "$off_partial" || has_line "$output" "$cleanup_deferred"; }; then
                result=1
            fi
        fi
        if [[ -n "$output" ]]; then
            if (( result == 0 )); then
                format_feedback "$output"
            else
                format_feedback "$output" >&2
            fi
        fi
        exit "$result"
        ;;
    -h|--help|help) usage ;;
    *) usage >&2; exit 2 ;;
esac

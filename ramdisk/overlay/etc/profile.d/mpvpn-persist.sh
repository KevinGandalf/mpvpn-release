# shellcheck shell=sh
# Show at login whether changes reach the USB key (persistent) or stay in RAM.
if [ -r /run/mpvpn/persist-status ]; then
	_s=$(cat /run/mpvpn/persist-status)
	_r=$(cat /run/mpvpn/persist-reason 2>/dev/null)
	if [ "$_s" = persistent ]; then
		echo "  Storage: PERSISTENT – $_r"
	else
		echo "  Storage: VOLATILE – changes are lost on reboot ($_r)"
	fi
	unset _s _r
fi
# Boot medium verification (mpvpn-verify).
if [ -r /run/mpvpn/image-verify ]; then
	_s=$(sed -n 's/^status=//p' /run/mpvpn/image-verify)
	_r=$(sed -n 's/^reason=//p' /run/mpvpn/image-verify)
	_v=$(sed -n 's/^version=//p' /run/mpvpn/image-verify)
	case "$_s" in
	ok) echo "  Image:   VERIFIED ${_v:+$_v }– $_r" ;;
	off) echo "  Image:   verification off" ;;
	*) echo "  Image:   $(echo "$_s" | tr '[:lower:]' '[:upper:]') – $_r" ;;
	esac
	[ -r /run/mpvpn/image-untrusted ] && echo "  Image:   NOT TRUSTED – USB key was not unlocked"
	unset _s _r _v
fi

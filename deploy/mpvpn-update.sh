# shellcheck shell=sh
# /etc/profile.d/mpvpn-update.sh – login hint when MPVPN found a new version
# (written by the running service to /run/mpvpn-update).
if [ -r /run/mpvpn-update ]; then
	_l=$(sed -n 's/^latest=//p' /run/mpvpn-update)
	_c=$(sed -n 's/^current=//p' /run/mpvpn-update)
	_i=$(sed -n 's/^installed=//p' /run/mpvpn-update)
	_m=$(sed -n 's/^mode=//p' /run/mpvpn-update)
	if [ -n "$_i" ]; then
		if [ "$(sed -n 's/^reboot=//p' /run/mpvpn-update)" = true ]; then
			echo "  Update:  MPVPN $_i written to the boot medium – reboot to start it"
		else
			echo "  Update:  MPVPN $_i installed – the service restarts with it"
		fi
	elif [ -n "$_l" ]; then
		echo "  Update:  NEW VERSION $_l available (installed $_c)"
		sed -n '/^changelog:$/,$p' /run/mpvpn-update | sed '1d' | head -n 8 | sed 's/^/           /'
		if [ "$_m" = manual ]; then
			echo "           $(sed -n 's/^note=//p' /run/mpvpn-update)"
		else
			echo "           details: mpvpn-pro -update-check   install: mpvpn-pro -update-apply"
		fi
	fi
	unset _l _c _i _m
fi
# Updates of the operating system (docs/os-updates.md).
if [ -r /run/mpvpn-osupdate ]; then
	sed 's/^/  System:  /' /run/mpvpn-osupdate
fi

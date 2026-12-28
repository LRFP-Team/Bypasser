#!/system/bin/sh
# Welcome #
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly EOF=255
readonly VK_POWER=13
readonly VK_SCREEN=20
readonly VK_UP=38
readonly VK_DOWN=40
readonly ModuleName="Bypasser"
readonly ModuleID="bypasser"
readonly DirectoryPermission="700"
readonly FilePermission="400"
readonly ExecutionPermission="500"
readonly DefaultReadTimeout=5
readonly TmpDirectoryPath="/data/local/tmp"
readonly OuterSymbolCount=200
readonly InnerSymbolCount=100
readonly StartTime="$(date '+%s.%N')"

repeatCharacters()
{
	printf "%${2}s" "" | tr " " "$1"
}

getCurrentScriptFilePath()
{
	case "$0" in
		-*)
			argument0="./$0"
			;;
		*)
			argument0="$0"
			;;
	esac
	scriptDirectoryPath="$(CDPATH= cd "$(dirname "${argument0}")" 2>/dev/null && pwd)"
	if [ -n "${scriptDirectoryPath}" ];
	then
		printf '%s/%s\n' "${scriptDirectoryPath%/}" "$(basename "${argument0}")"
		return ${EXIT_SUCCESS}
	else
		return ${EXIT_FAILURE}
	fi
}

clearCaches()
{
	sync && echo 3 > /proc/sys/vm/drop_caches
	return $?
}

setBypasserPermissions()
{
	returnStatus=${EXIT_SUCCESS}
	if ! chown -R root:root ".";
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type d -exec chmod "${DirectoryPermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f ! -name "*.sh" -exec chmod "${FilePermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f -name "*.sh" -exec chmod "${ExecutionPermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	return ${returnStatus}
}

ui_print ""
ui_print "$(repeatCharacters "#" "${OuterSymbolCount}")"
ui_print "Welcome to the installer of the ${ModuleName} rooting-layer system module! "
ui_print "The absolute path to this script is \"$(getCurrentScriptFilePath)\". "
if chmod "${DirectoryPermission}" "${MODPATH}" && cd "${MODPATH}" && [ "$(basename "$(pwd)")" = "${ModuleID}" ];
then
	ui_print "The current working directory is \"$(pwd)\". "
else
	abort "[Fatal] The current working directory is \"$(pwd)\", which is unexpected. "
fi
if clearCaches;
then
	ui_print "Successfully cleared caches. "
else
	ui_print "[Warning] Failed to clear caches. "
fi
if setBypasserPermissions;
then
	ui_print "Successfully set permissions. "
else
	ui_print "[Warning] Failed to set permissions. "
fi

# Hash #
sha512SuccessCount=0
sha512TotalCount=0

for filePath in $(find . -type f ! -name "*.sha512");
do
	sha512TotalCount=$((sha512TotalCount + 1))
	if [ "${sha512TotalCount}" -ge 1 ] && [ "${sha512TotalCount}" -le 9 ];
	then
		sha512TotalCountString="0${sha512TotalCount}"
	else
		sha512TotalCountString="${sha512TotalCount}"
	fi
	sha512Computed=$(sha512sum "${filePath}" | cut -d " " -f1)
	sha512FilePath="${filePath}.sha512"
	if [ -f "${sha512FilePath}" ];
	then
		sha512Expected="$(cat "${sha512FilePath}")"
		if [ "${sha512Computed}" = "${sha512Expected}" ];
		then
			case "${filePath}" in
				*.sh)
					if sh -n "${filePath}";
					then
						sha512SuccessCount=$((sha512SuccessCount + 1))
						ui_print "[${sha512TotalCountString}] Successfully verified \"${filePath}\" and it successfully passed the local shell syntax check (sh). "
					else
						ui_print "[${sha512TotalCountString}] Successfully verified \"${filePath}\" but it failed to pass the local shell syntax check (sh). "
					fi
					;;
				*)
					sha512SuccessCount=$((sha512SuccessCount + 1))
					ui_print "[${sha512TotalCountString}] Successfully verified \"${filePath}\". "
					;;
			esac
		else
			ui_print "[${sha512TotalCountString}] Failed to verify \"${filePath}\". "
		fi
	else
		ui_print "[${sha512TotalCountString}] Failed to find the corresponding SHA-512 value file to verify \"${filePath}\". "
	fi
done
ui_print "Finished checking ${sha512SuccessCount} / ${sha512TotalCount} file(s). "
if [ "${sha512TotalCount}" -eq "${sha512SuccessCount}" ];
then
	ui_print "Successfully verified all the files and they all passed the local shell syntax check (sh). "
	if find . -type f -name "*.sha512" -exec rm -f {} +;
	then
		ui_print "Successfully removed all the SHA-512 value files. "
	else
		ui_print "[Warning] Failed to remove all the SHA-512 value files. "
	fi
else
	abort "Error: Failed to verify all the files or some of the scripts failed to pass the local shell syntax check (sh). "
fi

# Action #
readonly ActionFilePath="action.sh"
gapTime=0

getTheKeyPressed()
{
	if printf '%s\n' "$1" | grep -qE '^[1-9][0-9]*$';
	then
		readTimeout=$1
	else
		readTimeout=${DefaultReadTimeout}
	fi
	
	case "$2" in
		"${TmpDirectoryPath}/"*[!/]*)
			namedPipeFilePath=$2
			;;
		*)
			namedPipeFileName="${ModuleID}$(date +%Y%m%d%H%M%S%N).$$"
			namedPipeFilePath="${TmpDirectoryPath}/${namedPipeFileName}"
			;;
	esac
	mkfifo "${namedPipeFilePath}" 2>/dev/null || { echo "Failed to create the named pipe file \"${namedPipeFilePath}\". "; return ${EOF}; }
	getevent -ql > "${namedPipeFilePath}" 2>/dev/null &
	childProcessID=$!
	(
		exec >/dev/null 2>&1
		sleep "${readTimeout}" &
		sleepProcessID=$!
		trap 'kill "${sleepProcessID}" 2>/dev/null; exit 0' TERM INT
		wait "${sleepProcessID}" 2>/dev/null && kill "${childProcessID}" 2>/dev/null
	) &
	timeoutProcessID=$!
	read -r pressString < "${namedPipeFilePath}"
	pressCode=$?
	kill "${timeoutProcessID}" 2>/dev/null
	kill "${childProcessID}" 2>/dev/null
	wait "${childProcessID}" 2>/dev/null
	wait "${timeoutProcessID}" 2>/dev/null
	rm -f "${namedPipeFilePath}"
	
	if [ "${EXIT_SUCCESS}" -eq "${pressCode}" ];
	then
		case "${pressString}" in
			*KEY_VOLUMEUP*)
				echo "The [+] was pressed. "
				return ${VK_UP}
				;;
			*KEY_VOLUMEDOWN*)
				echo "The [-] was pressed. "
				return ${VK_DOWN}
				;;
			*KEY_POWER*)
				echo "The power key was pressed. "
				return ${VK_POWER}
				;;
			*ABS_MT_TRACKING_ID*)
				echo "The screen was pressed. "
				return ${VK_SCREEN}
				;;
			*)
				echo "The following unknown event occurred. "
				printf '%s\n' "${pressString}" | sed "s/^/$(printf '\t')/"
				return ${EXIT_FAILURE}
				;;
		esac
	else
		echo "Users did not respond within ${readTimeout} second(s). "
		return ${EOF}
	fi
}

computeTimeDelta()
{
	endTimeString="$1"
	endTimeInteger="$(printf '%s\n' "${endTimeString%%.*}" | sed 's/^0*//')"
	if [ -z "${endTimeInteger}" ];
	then
		endTimeInteger=0
	fi
	endTimeDecimal="$(printf '%s\n' "${endTimeString}" | sed -n 's/^[^.]*\.\([0-9]\{1,9\}\).*/\1/p')"
	[ -z "${endTimeDecimal}" ] && endTimeDecimal=0
	startTimeString="$2"
	startTimeInteger="$(printf '%s\n' "${startTimeString%%.*}" | sed 's/^0*//')"
	if [ -z "${startTimeInteger}" ];
	then
		startTimeInteger=0
	fi
	startTimeDecimal="$(printf '%s\n' "${startTimeString}" | sed -n 's/^[^.]*\.\([0-9]\{1,9\}\).*/\1/p')"
	[ -z "${startTimeDecimal}" ] && startTimeDecimal=0
	returnStatus=0
	lowerIntegerBorrowFlag="false"
	if printf '%s\n' "${startTimeDecimal}" | grep -qE '^[0-9]{1,9}$' && printf '%s\n' "${endTimeDecimal}" | grep -qE '^[0-9]{1,9}$';
	then
		endTimeDecimal="$(printf "%-9s" "${endTimeDecimal}" | tr ' ' '0' | sed 's/^0*//')"
		[ -z "${endTimeDecimal}" ] && endTimeDecimal=0
		startTimeDecimal="$(printf "%-9s" "${startTimeDecimal}" | tr ' ' '0' | sed 's/^0*//')"
		[ -z "${startTimeDecimal}" ] && startTimeDecimal=0
		if [ "${endTimeDecimal}" -ge "${startTimeDecimal}" ];
		then
			timeDeltaDecimal=$((endTimeDecimal - startTimeDecimal))
		else
			lowerIntegerBorrowFlag="true"
			timeDeltaDecimal=$((1000000000 + endTimeDecimal - startTimeDecimal))
		fi
	else
		timeDeltaDecimal=0
		returnStatus=$((returnStatus | 1))
	fi
	if printf '%s\n' "${startTimeInteger}" | grep -qE '^([1-9][0-9]*|0)$' && printf '%s\n' "${endTimeInteger}" | grep -qE '^([1-9][0-9]*|0)$';
	then
		endTimeIntegerLength=${#endTimeInteger}
		if [ "${endTimeIntegerLength}" -ge 19 ];
		then
			returnStatus=$((returnStatus | 4))
			echo 0
			return ${returnStatus}
		elif [ "${endTimeIntegerLength}" -ge 10 ];
		then
			endTimeIntegerLowerDigits="$(printf '%s\n' "${endTimeInteger}" | sed 's/^.*\(.\{9\}\)$/\1/; s/^0*//')"
			[ -z "${endTimeIntegerLowerDigits}" ] && endTimeIntegerLowerDigits=0
			endTimeIntegerHigherDigits="$(printf '%s\n' "${endTimeInteger}" | sed 's/.\{9\}$//')"
			[ -z "${endTimeIntegerHigherDigits}" ] && endTimeIntegerHigherDigits=0
		else
			endTimeIntegerLowerDigits="${endTimeInteger}"
			endTimeIntegerHigherDigits=0
		fi
		startTimeIntegerLength=${#startTimeInteger}
		if [ "${startTimeIntegerLength}" -ge 19 ];
		then
			returnStatus=$((returnStatus | 4))
			echo 0
			return ${returnStatus}
		elif [ "${startTimeIntegerLength}" -ge 10 ];
		then
			startTimeIntegerLowerDigits="$(printf '%s\n' "${startTimeInteger}" | sed 's/^.*\(.\{9\}\)$/\1/; s/^0*//')"
			[ -z "${startTimeIntegerLowerDigits}" ] && startTimeIntegerLowerDigits=0
			startTimeIntegerHigherDigits="$(printf '%s\n' "${startTimeInteger}" | sed 's/.\{9\}$//')"
			[ -z "${startTimeIntegerHigherDigits}" ] && startTimeIntegerHigherDigits=0
		else
			startTimeIntegerLowerDigits="${startTimeInteger}"
			startTimeIntegerHigherDigits=0
		fi
		higherIntegerBorrowFlag="false"
		if [ "true" = "${lowerIntegerBorrowFlag}" ];
		then
			if [ "${endTimeIntegerLowerDigits}" -ge "$((startTimeIntegerLowerDigits + 1))" ];
			then
				timeDeltaIntegerLowerDigits=$((endTimeIntegerLowerDigits - startTimeIntegerLowerDigits - 1))
			else
				higherIntegerBorrowFlag="true"
				timeDeltaIntegerLowerDigits=$((1000000000 + endTimeIntegerLowerDigits - startTimeIntegerLowerDigits - 1))
			fi
		else
			if [ "${endTimeIntegerLowerDigits}" -ge "${startTimeIntegerLowerDigits}" ];
			then
				timeDeltaIntegerLowerDigits=$((endTimeIntegerLowerDigits - startTimeIntegerLowerDigits))
			else
				higherIntegerBorrowFlag="true"
				timeDeltaIntegerLowerDigits=$((1000000000 + endTimeIntegerLowerDigits - startTimeIntegerLowerDigits))
			fi
		fi
		if [ "true" = "${higherIntegerBorrowFlag}" ];
		then
			timeDeltaIntegerHigherDigits=$((endTimeIntegerHigherDigits - startTimeIntegerHigherDigits - 1))
		else
			timeDeltaIntegerHigherDigits=$((endTimeIntegerHigherDigits - startTimeIntegerHigherDigits))
		fi
		if [ "${timeDeltaIntegerHigherDigits}" -lt 0 ];
		then
			returnStatus=$((returnStatus | 8))
			echo 0
			return ${returnStatus}
		fi
		timeDeltaInteger="${timeDeltaIntegerHigherDigits}$(printf "%09d" "${timeDeltaIntegerLowerDigits}")"
		timeDeltaInteger="$(printf '%s\n' "${timeDeltaInteger}" | sed 's/^0*//')"
		[ -z "${timeDeltaInteger}" ] && timeDeltaInteger=0
	else
		returnStatus=$((returnStatus | 2))
		echo 0
		return ${returnStatus}
	fi
	if [ "${timeDeltaDecimal}" -eq 0 ];
	then
		echo "${timeDeltaInteger}"
	else
		echo "${timeDeltaInteger}.$(printf "%09d" "${timeDeltaDecimal}")"
	fi
	return ${returnStatus}
}

if [ -f "${ActionFilePath}" ];
then
	if [ -x "${ActionFilePath}" ];
	then
		if ! sh -n "${ActionFilePath}";
		then
			abort "Error: The \`\`${ActionFilePath}\`\` failed to pass the local shell syntax check (sh). "
		fi
	else
		abort "Error: The \`\`${ActionFilePath}\`\` was not executable. "
	fi
else
	abort "Error: The \`\`${ActionFilePath}\`\` was missing. "
fi
ui_print "Please press the [+] or [-] key in ${DefaultReadTimeout} seconds if you want to perform the local scanning (\`\`/data\`\`). Otherwise, you may touch the screen to skip the timing. "
startGapTime="$(date '+%s.%N')"
keyMessage="$(getTheKeyPressed)"
keyCode=$?
endGapTime="$(date '+%s.%N')"
gapTime="$(computeTimeDelta "${endGapTime}" "${startGapTime}")"
ui_print "${keyMessage}"
ui_print "$(repeatCharacters "=" "${InnerSymbolCount}")"
actionStrings="$(sh "${ActionFilePath}" "${keyCode}")"
exitStatus=$?
ui_print "${actionStrings}"
ui_print "$(repeatCharacters "=" "${InnerSymbolCount}")"
if [ "${EXIT_SUCCESS}" -eq "${exitStatus}" ];
then
	ui_print "Successfully executed the \`\`${ActionFilePath}\`\` (${exitStatus}). "
else
	ui_print "[Warning] The execution of \`\`${ActionFilePath}\`\` returned a non-zero exit code (${exitStatus}). "
fi

# Finish #
readonly EndTime="$(date '+%s.%N')"
readonly TimeDelta="$(computeTimeDelta "$(computeTimeDelta "${EndTime}" "${StartTime}")" "${gapTime}")"

if setBypasserPermissions;
then
	ui_print "Successfully set permissions. "
else
	ui_print "[Warning] Failed to set permissions. "
fi
if clearCaches;
then
	ui_print "Successfully cleared caches. "
else
	ui_print "[Warning] Failed to clear caches. "
fi
ui_print "Finished executing the \`\`customize.sh\`\` in ${TimeDelta} second(s). "
ui_print "$(repeatCharacters "#" "${OuterSymbolCount}")"
ui_print ""

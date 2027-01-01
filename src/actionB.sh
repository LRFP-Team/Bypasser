#!/system/bin/sh

# Welcome (0b0000X) #
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly EOF=255
readonly CurrentAB="B"
readonly CurrentScriptFileName="action${CurrentAB}.sh"
readonly AdbDirectoryPath="/data/adb"
readonly ModuleDirectoryPath="${AdbDirectoryPath}/modules"
readonly ModuleUpdateDirectoryPath="${AdbDirectoryPath}/modules_update"
readonly ModuleID="bypasser"
readonly ModuleName="Bypasser"
readonly DirectoryPermission="700"
readonly FilePermission="400"
readonly ExecutionPermission="500"
readonly DefaultAndroidMajorVersion=17
readonly KSUDirectoryPath="${AdbDirectoryPath}/ksu"
readonly ApatchDirectoryPath="${AdbDirectoryPath}/ap"
readonly MagiskDirectoryPath="${AdbDirectoryPath}/magisk"
readonly MinimumKSUActionVersionCode=11981
readonly MinimumApatchActionVersionCode=10927
readonly MagiskVulnerabilityVersionCode=27007
readonly MinimumMagiskActionVersionCode=28000
readonly StartTime=$(date '+%s.%N')

getBypasserDirectoryPath()
{
	case "$0" in
		-*)
			argument0="./$0"
			;;
		*)
			argument0="$0"
			;;
	esac
	logicalBypasserDirectoryPath="$(CDPATH= cd "$(dirname "${argument0}")" && pwd)"
	physicalBypasserDirectoryPath="$(CDPATH= cd "$(dirname "${argument0}")" && pwd -P)"
	if [ "${logicalBypasserDirectoryPath}" = "${physicalBypasserDirectoryPath}" ] && [ "$(basename "${argument0}")" = "${CurrentScriptFileName}" ];
	then
		if [ "${physicalBypasserDirectoryPath}" = "${ModuleDirectoryPath}/${ModuleID}" ];
		then
			echo "${ModuleDirectoryPath}/${ModuleID}"
			return ${EXIT_SUCCESS}
		elif [ "${physicalBypasserDirectoryPath}" = "${ModuleUpdateDirectoryPath}/${ModuleID}" ];
		then
			echo "${ModuleUpdateDirectoryPath}/${ModuleID}"
			return ${EXIT_SUCCESS}
		else
			return ${EXIT_FAILURE}
		fi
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

if ! bypasserDirectoryPath="$(getBypasserDirectoryPath 2>/dev/null)";
then
	echo "[Fatal] This script is on an unusual path or is executed incorrectly. " >&2
	exit ${EOF}
fi
if ! { chmod "${DirectoryPermission}" "${bypasserDirectoryPath}" && cd "${bypasserDirectoryPath}"; } >/dev/null 2>&1;
then
	echo "[Fatal] The current working directory is \"$(pwd)\", which is unexpected. " >&2
	exit ${EOF}
fi
exitStatus=${EXIT_SUCCESS}
echo "Welcome to the \`\`${CurrentScriptFileName}\`\` of the ${ModuleName} rooting-layer system module! "
echo "The absolute path to this script slot is \"${bypasserDirectoryPath}/${CurrentScriptFileName}\". "
echo "The current working directory is \"$(pwd)\". "
if clearCaches;
then
	echo "Successfully cleared caches. "
else
	exitStatus=$((exitStatus | ${EXIT_FAILURE}))
	echo "Failed to clear caches. "
fi
if setBypasserPermissions;
then
	echo "Successfully set permissions. "
else
	exitStatus=$((exitStatus | ${EXIT_FAILURE}))
	echo "Failed to set permissions. "
fi
androidVersion="$(getprop ro.build.version.release)"
androidMajorVersion="${androidVersion%%.*}"
if echo "${androidMajorVersion}" | grep -qE '^[0-9]+$';
then
	echo "The Android major version is ${androidMajorVersion}. "
else
	androidMajorVersion=${DefaultAndroidMajorVersion}
	echo "Failed to detect the Android major version, which has been defaulted to ${androidMajorVersion}. "
fi
bootMode=""
case "$(dumpsys display 2>/dev/null | grep -o 'mSafeMode=[a-z]*' | cut -d '=' -f2)" in
	"true")
		bootMode="safe"
		;;
	"false")
		bootMode="normal"
		;;
esac
pauseFlag="true"
if [ "true" = "${BOOTMODE}" ] || [ -n "${bootMode}" ];
then
	if [ -n "${bootMode}" ];
	then
		echo "Booted: The device is working in ${bootMode} mode. "
	else
		echo "Booted: The device is working in an unknown mode. "
	fi
	if [ "true" = "${KSU}" ];
	then
		if [ "true" = "${KSU_SUKISU}" ] || [ "true" = "${BAKASU}" ];
		then
			pauseFlag="false"
		fi
		echo "KSU (${KSU_VER_CODE}): Please "
		echo "- deploy the latest BakaSU (LKM mode) with only applications requiring root privileges configured and granted in the BakaSU Manager, "
		echo "- embed the latest SUSFS matching the kernel version via \`\`ksud insmod *.ko\`\` with the latest BRENE system module installed, "
		echo "- install the latest Zygisk Next module as a system module with Denylist Policy set to Unmount Only, "
		echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
		echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
		if [ "${androidMajorVersion}" -ge 12 ];
		then
			echo "- install the latest OhMyKeymint module as a system module, "
			echo "- install the latest Audit Patch module as a system module, and"
			echo "- activate the latest FuseFixer plugin. "
		else
			echo "- install the latest Play Integrity Fix (PIF) module as a system module, "
			echo "- install the latest TEESimulator module as a system module with the correct configurations, and"
			echo "- install the latest Audit Patch module as a system module. "
		fi
		if [ ! -d "${KSUDirectoryPath}" ];
		then
			echo "The KSU directory does not exist while KSU or one of its variants is using. "
		fi
		if [ -d "${ApatchDirectoryPath}" ];
		then
			echo "The Apatch directory exists while KSU or one of its variants is using. Please consider removing the Apatch directory. "
		fi
		if [ -d "${MagiskDirectoryPath}" ];
		then
			echo "The Magisk directory exists while KSU or one of its variants is using. Please consider removing the Magisk directory. "
		fi
		if [ ${KSU_VER_CODE} -ge ${MinimumKSUActionVersionCode} ];
		then
			echo "The action button is supported (KSU ${KSU_VER_CODE} >= ${MinimumKSUActionVersionCode}). "
		else
			echo "[Warning] The action button is not supported (KSU ${KSU_VER_CODE}). You can update dynamic configurations only by flashing this module. Please try to use the latest KSU (>= ${MinimumKSUActionVersionCode}). "
		fi
	elif [ "true" = "${APATCH}" ];
	then
		echo "Apatch (${APATCH_VER_CODE}): Please "
		echo "- deploy the latest Apatch with only applications requiring root privileges configured and granted in the Apatch Manager, "
		echo "- embed the latest NoHello as a kernel module, "
		if [ "${androidMajorVersion}" -le 12 ];
		then
			echo "- embed the latest Cherish Peekaboo as a kernel module, "
		fi
		echo "- install the latest Zygisk Next module as a system module with Denylist Policy set to Unmount Only, "
		echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
		echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
		if [ "${androidMajorVersion}" -ge 12 ];
		then
			echo "- install the latest OhMyKeymint module as a system module, "
			echo "- install the latest Audit Patch module as a system module, and"
			echo "- activate the latest FuseFixer plugin. "
		else
			echo "- install the latest Play Integrity Fix (PIF) module as a system module, "
			echo "- install the latest TEESimulator module as a system module with the correct configurations, and"
			echo "- install the latest Audit Patch module as a system module. "
		fi
		if [ -d "${KSUDirectoryPath}" ];
		then
			echo "The KSU directory exists while Apatch is using. Please consider removing the KSU directory. "
		fi
		if [ ! -d "${ApatchDirectoryPath}" ];
		then
			echo "The Apatch directory does not exist while Apatch is using. "
		fi
		if [ -d "${MagiskDirectoryPath}" ];
		then
			echo "The Magisk directory exists while Apatch is using. Please consider removing the Magisk directory. "
		fi
		if [ ${APATCH_VER_CODE} -ge ${MinimumApatchActionVersionCode} ];
		then
			echo "The action button is supported (Apatch ${APATCH_VER_CODE} >= ${MinimumApatchActionVersionCode}). "
		else
			echo "[Warning] The action button is not supported (Apatch ${APATCH_VER_CODE}). You can update dynamic configurations only by flashing this module. Please try to use the latest Apatch (>= ${MinimumApatchActionVersionCode}). "
		fi
	else
		if command -v magisk >/dev/null 2>&1;
		then
			if [ -z "${MAGISK_VER_CODE}" ];
			then
				MAGISK_VER_CODE="$(magisk -V)"
				if ! echo "${MAGISK_VER_CODE}" | grep -qE '^(0|[1-9][0-9]*)$';
				then
					MAGISK_VER_CODE=""
				fi
			fi
			if [ -z "${MAGISK_VER}" ];
			then
				MAGISK_VER="$(magisk -v | cut -d ':' -f1)"
			fi
		fi
		if [ -n "${MAGISK_VER_CODE}" ];
		then
			pauseFlag="false"
			case "${MAGISK_VER}" in
				*-kitsune|*-delta)
					echo "Magisk Delta (${MAGISK_VER_CODE}): Please "
					echo "- deploy the latest Magisk Delta with the built-in Zygisk enabled, the whitelist mode enabled, and only applications requiring root privileges configured and granted in the Magisk Delta Manager, "
					echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
					echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
					if [ "${androidMajorVersion}" -ge 12 ];
					then
						echo "- install the latest OhMyKeymint module as a system module, "
						echo "- install the latest Audit Patch module as a system module, "
						echo "- install the latest bindhosts or the built-in Systemless hosts module (optional), and"
						echo "- activate the latest FuseFixer plugin. "
					else
						echo "- install the latest Play Integrity Fix (PIF) module as a system module, "
						echo "- install the latest TEESimulator module as a system module with the correct configurations, "
						echo "- install the latest Audit Patch module as a system module, and"
						echo "- install the latest bindhosts or the built-in Systemless hosts module (optional). "
					fi
					echo "Please consider switching to the latest Magisk Alpha if possible. "
					;;
				*)
					case "${MAGISK_VER}" in
						*-alpha)
							printf '%s' "Magisk Alpha "
							;;
						*-beta)
							printf '%s' "Magisk Beta "
							;;
						*-canary)
							printf '%s' "Magisk Canary "
							;;
						*)
							printf '%s' "Magisk "
							;;
					esac
					echo "(${MAGISK_VER_CODE}): Please "
					echo "- deploy the latest Magisk Alpha with the built-in Zygisk and denylist disabled, "
					echo "- launch applications requiring root privileges with root privileges granted, "
					echo "- install the latest Zygisk Next module as a system module with Denylist Policy set to Unmount Only, "
					echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
					echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
					if [ "${androidMajorVersion}" -ge 12 ];
					then
						echo "- install the latest OhMyKeymint module as a system module, "
						echo "- install the latest Audit Patch module as a system module, "
						echo "- install the latest bindhosts or the built-in Systemless hosts module (optional), and"
						echo "- activate the latest FuseFixer plugin. "
					else
						echo "- install the latest Play Integrity Fix (PIF) module as a system module, "
						echo "- install the latest TEESimulator module as a system module with the correct configurations, "
						echo "- install the latest Audit Patch module as a system module, and"
						echo "- install the latest bindhosts or the built-in Systemless hosts module (optional). "
					fi
					;;
			esac
			if [ "${MAGISK_VER_CODE}" -lt "${MagiskVulnerabilityVersionCode}" ];
			then
				echo "Magisk versions before ${MagiskVulnerabilityVersionCode} can contain severe privilege escalation vulnerability. You are using Magisk ${MAGISK_VER_CODE}. Please update it as soon as possible. "
			fi
			uname -r | grep -qE -- '-android[0-9]+-' && echo "Unavoidable Magisk detection methods have been publicly disclosed. Please consider using KernelSU or its variants. "
			if [ -d "${KSUDirectoryPath}" ];
			then
				echo "The KSU directory exists while Magisk or one of its variants is using. Please consider removing the KSU directory. "
			fi
			if [ -d "${ApatchDirectoryPath}" ];
			then
				echo "The Apatch directory exists while Magisk or one of its variants is using. Please consider removing the Apatch directory. "
			fi
			if [ ! -d "${MagiskDirectoryPath}" ];
			then
				echo "The Magisk directory does not exist while Magisk or one of its variants is using. "
			fi
			if [ ${MAGISK_VER_CODE} -ge ${MinimumMagiskActionVersionCode} ];
			then
				echo "The action button is supported (Magisk ${MAGISK_VER_CODE} >= ${MinimumMagiskActionVersionCode}). "
			else
				echo "[Warning] The action button is not supported (Magisk ${MAGISK_VER_CODE}). You can update dynamic configurations only by flashing this module. Please try to use the latest Magisk (>= ${MinimumMagiskActionVersionCode}). "
			fi
		else
			echo "[Warning] The rooting solution used is unknown. "
		fi
	fi
else
	echo "[Warning] The device is not working in boot mode. "
fi
if [ "$#" -lt 1 ];
then
	pauseFlag="false"
fi
echo ""

# Update (0b000X0) #
echo "# Update (0b000X0) #"
readonly CurlTimeout=10
readonly TargetAB="$(case "${CurrentAB}" in B) echo "A" ;; *) echo "B" ;; esac)"
readonly TargetScriptFileName="action${TargetAB}.sh"
readonly TargetActionDigestURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${TargetScriptFileName}.sha512"
readonly TargetScriptFilePath="${TargetScriptFileName}"
readonly WebrootName="webroot"
readonly WebrootDirectoryPath="${WebrootName}"
readonly ActionPropFileName="action.prop"
readonly ActionPropFilePath="${WebrootDirectoryPath}/${ActionPropFileName}"
readonly TargetActionContentURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${TargetScriptFileName}"
readonly CPPBinaryFileName="generate_$(getprop ro.product.cpu.abi)"
readonly CPPBinaryDigestURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/generators/${CPPBinaryFileName}.sha512"
readonly CPPBinaryDirectoryPath="generators"
readonly CPPBinaryFilePath="${CPPBinaryDirectoryPath}/${CPPBinaryFileName}"
readonly DownloadTimeout=50
readonly ProgressBarWidth=40
readonly CPPBinaryURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/generators/${CPPBinaryFileName}"
readonly WebrootDigestUrl="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${WebrootName}.zip.sha512"
readonly WebrootUrl="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${WebrootName}.zip"
readonly WebrootFilePath="${WebrootName}.zip"

updatedAB="${CurrentAB}"
shellDigest="$(curl -sSfL -m ${CurlTimeout} "${TargetActionDigestURL}")"
if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -n "${shellDigest}" ];
then
	echo "Successfully fetched the SHA-512 value of the latest \`\`${TargetScriptFileName}\`\` from GitHub. "
	if [ -f "${TargetScriptFilePath}" ] && [ "$(sha512sum "${TargetScriptFilePath}" | cut -d ' ' -f1)" = "${shellDigest}" ];
	then
		echo "The target action \`\`${TargetScriptFilePath}\`\` is already up-to-date. "
		if [ -f "${ActionPropFilePath}" ] && [ "$(cat "${ActionPropFilePath}")" = "${CurrentAB}" ];
		then
			echo "The action slot remained ${CurrentAB}. "
		else
			echo "The action slot seemed inconsistent with the actual one. "
			rm -f "${ActionPropFilePath}" && printf '%s' "${CurrentAB}" > "${ActionPropFilePath}" && chmod "${FilePermission}" "${ActionPropFilePath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ActionPropFilePath}" ];
			then
				echo "Successfully synchronized the actual action slot to \"${ActionPropFilePath}\". "
			else
				exitStatus=$((exitStatus | 2))
				echo "Failed to synchronize the actual action slot to \"${ActionPropFilePath}\". "
			fi
		fi
	else
		echo "The target action \`\`${TargetScriptFilePath}\`\` is out-of-date and needs to be updated. "
		rm -f "${TargetScriptFilePath}.tmp"
		curl -sSfL -m ${CurlTimeout} "${TargetActionContentURL}" -o "${TargetScriptFilePath}.tmp"
		if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -s "${TargetScriptFilePath}.tmp" ];
		then
			echo "Successfully fetched the latest \`\`${TargetScriptFileName}\`\` from GitHub. "
			if [ "$(sha512sum "${TargetScriptFilePath}.tmp" | cut -d ' ' -f1)" = "${shellDigest}" ];
			then
				echo "Successfully verified the latest \`\`${TargetScriptFileName}\`\`. "
				if sh -n "${TargetScriptFilePath}.tmp";
				then
					echo "The latest \`\`${TargetScriptFileName}\`\` successfully passed the local shell syntax check (sh). "
					chmod "${ExecutionPermission}" "${TargetScriptFilePath}.tmp" && mv -f "${TargetScriptFilePath}.tmp" "${TargetScriptFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${TargetScriptFilePath}" ];
					then
						echo "Successfully updated \`\`${TargetScriptFilePath}\`\`. "
						updatedAB="${TargetAB}"
						rm -f "${ActionPropFilePath}" && printf '%s' "${TargetAB}" > "${ActionPropFilePath}" && chmod "${FilePermission}" "${ActionPropFilePath}"
						if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ActionPropFilePath}" ];
						then
							echo "Successfully swapped the action slot to ${TargetAB} in \"${ActionPropFilePath}\". "
						else
							exitStatus=$((exitStatus | 2))
							echo "Failed to swap the action slot to ${TargetAB} in \"${ActionPropFilePath}\". "
						fi
					else
						rm -f "${TargetScriptFilePath}.tmp"
						exitStatus=$((exitStatus | 2))
						echo "Failed to update \`\`${TargetScriptFilePath}\`\`. "
					fi
				else
					rm -f "${TargetScriptFilePath}.tmp"
					exitStatus=$((exitStatus | 2))
					echo "The latest \`\`${TargetScriptFileName}\`\` failed to pass the local shell syntax check (sh). "
				fi
			else
				rm -f "${TargetScriptFilePath}.tmp"
				exitStatus=$((exitStatus | 2))
				echo "Failed to verify the latest \`\`${TargetScriptFileName}\`\`. "
			fi
		else
			rm -f "${TargetScriptFilePath}.tmp"
			exitStatus=$((exitStatus | 2))
			echo "Failed to fetch the latest \`\`${TargetScriptFileName}\`\` from GitHub. "
		fi
	fi
else
	exitStatus=$((exitStatus | 2))
	echo "Failed to fetch the SHA-512 value of the latest \`\`${TargetScriptFileName}\`\` from GitHub. "
fi
cppBinaryDigest="$(curl -sSfL -m ${CurlTimeout} "${CPPBinaryDigestURL}")"
if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -n "${cppBinaryDigest}" ];
then
	echo "Successfully fetched the SHA-512 value of the latest \`\`${CPPBinaryFilePath}\`\` from GitHub. "
	if [ -f "${CPPBinaryFilePath}" ] && [ "$(sha512sum "${CPPBinaryFilePath}" | cut -d ' ' -f1)" = "${cppBinaryDigest}" ];
	then
		echo "The generator is already up-to-date. "
	else
		echo "The current generator is out-of-date and needs to be updated. "
		abortFlag=${EXIT_SUCCESS}
		if [ -f "${CPPBinaryFilePath}" ];
		then
			rm -f "${CPPBinaryFilePath}.bak" && mv "${CPPBinaryFilePath}" "${CPPBinaryFilePath}.bak"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${CPPBinaryFilePath}.bak" ];
			then
				echo "Successfully backed up \"${CPPBinaryFilePath}\" by renaming it to \"${CPPBinaryFilePath}.bak\". "
			else
				abortFlag=${EXIT_FAILURE}
				exitStatus=$((exitStatus | 2))
				echo "Failed to back up \"${CPPBinaryFilePath}\" by renaming it to \"${CPPBinaryFilePath}.bak\". "
			fi
		else
			echo "Skipped backing up the old generator \"${CPPBinaryFilePath}\" due to its absence. "
			mkdir -p "${CPPBinaryDirectoryPath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${CPPBinaryDirectoryPath}" ];
			then
				echo "Successfully prepared the directory \"${CPPBinaryDirectoryPath}\". "
			else
				abortFlag=${EXIT_FAILURE}
				exitStatus=$((exitStatus | 2))
				echo "Failed to prepare the directory \"${CPPBinaryDirectoryPath}\". "
			fi
		fi
		if [ "${EXIT_SUCCESS}" -eq "${abortFlag}" ];
		then
			echo "Trying to download the latest generator within ${DownloadTimeout} seconds. "
			COLUMNS=${ProgressBarWidth} curl -fL --progress-bar --connect-timeout ${CurlTimeout} -m ${DownloadTimeout} "${CPPBinaryURL}" -o "${CPPBinaryFilePath}"
			if [ "$(sha512sum "${CPPBinaryFilePath}" | cut -d ' ' -f1)" = "${cppBinaryDigest}" ];
			then
				echo "Successfully updated and verified the generator. "
				if [ -f "${CPPBinaryFilePath}.bak" ];
				then
					rm -f "${CPPBinaryFilePath}.bak"
					if [ "$?" -eq "${EXIT_SUCCESS}" ];
					then
						echo "Successfully removed \"${CPPBinaryFilePath}.bak\". "
					else
						echo "Failed to remove \"${CPPBinaryFilePath}.bak\". "
					fi
				else
					echo "The backup file \"${CPPBinaryFilePath}.bak\" to be removed did not exist. "
				fi
			else
				exitStatus=$((exitStatus | 2))
				echo "Failed to update or verify the generator. "
				if [ -f "${CPPBinaryFilePath}.bak" ];
				then
					rm -f "${CPPBinaryFilePath}" && mv "${CPPBinaryFilePath}.bak" "${CPPBinaryFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${CPPBinaryFilePath}" ];
					then
						echo "Successfully restored \"${CPPBinaryFilePath}.bak\" to \"${CPPBinaryFilePath}\". "
					else
						echo "Failed to restore \"${CPPBinaryFilePath}.bak\" to \"${CPPBinaryFilePath}\". "
					fi
				else
					echo "The backup file \"${CPPBinaryFilePath}.bak\" to be restored did not exist. "
				fi
			fi
		fi
	fi
else
	exitStatus=$((exitStatus | 2))
	echo "Failed to fetch the SHA-512 value of the latest \`\`${CPPBinaryFileName}\`\` from GitHub. "
fi
webrootDigest="$(curl -sSfL -m ${CurlTimeout} "${WebrootDigestUrl}")"
if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -n "${webrootDigest}" ];
then
	echo "Successfully fetched the SHA-512 value of the latest ZIP file of the web UI. "
	if [ -d "${WebrootDirectoryPath}" ] && [ "$(find "${WebrootDirectoryPath}" -type f ! -name "*.sha512" ! -name "*.prop" -exec sha512sum {} \; | sort)" = "${webrootDigest}" ];
	then
		echo "The current web UI is already up-to-date. "
	else
		echo "The current web UI is out-of-date and needs to be updated. "
		abortFlag=${EXIT_SUCCESS}
		if [ -d "${WebrootDirectoryPath}" ];
		then
			rm -rf "${WebrootDirectoryPath}.bak" && mv -fT "${WebrootDirectoryPath}" "${WebrootDirectoryPath}.bak"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${WebrootDirectoryPath}.bak" ];
			then
				echo "Successfully backed up \"${WebrootDirectoryPath}\" by renaming it to \"${WebrootDirectoryPath}.bak\". "
			else
				abortFlag=${EXIT_FAILURE}
				exitStatus=$((exitStatus | 2))
				echo "Failed to back up \"${WebrootDirectoryPath}\" by renaming it to \"${WebrootDirectoryPath}.bak\". "
			fi
		else
			echo "Skipped backing up the old web UI directory \"${WebrootDirectoryPath}\" due to its absence. "
		fi
		if [ "${EXIT_SUCCESS}" -eq "${abortFlag}" ];
		then
			echo "Trying to download the latest web UI within ${DownloadTimeout} seconds. "
			curl -fL --progress-bar --connect-timeout ${CurlTimeout} -m ${DownloadTimeout} "${WebrootUrl}" -o "${WebrootFilePath}" && unzip "${WebrootFilePath}" -d "${WebrootDirectoryPath}" && rm -f "${WebrootFilePath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${WebrootDirectoryPath}" ] && [ "$(find "${WebrootDirectoryPath}" -type f ! -name "*.sha512" ! -name "*.prop" -exec sha512sum {} \; | sort)" = "${webrootDigest}" ];
			then
				echo "Successfully updated and verified the web UI. "
				if [ -d "${WebrootDirectoryPath}.bak" ];
				then
					rm -f "${ActionPropFilePath}" && printf '%s' "${updatedAB}" > "${ActionPropFilePath}" && chmod "${FilePermission}" "${ActionPropFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ];
					then
						echo "Successfully restored the action slot \"${updatedAB}\". "
						rm -rf "${WebrootDirectoryPath}.bak"
						if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ ! -e "${WebrootDirectoryPath}.bak" ];
						then
							echo "Successfully removed \"${WebrootDirectoryPath}.bak\". "
						else
							echo "Failed to remove \"${WebrootDirectoryPath}.bak\". "
						fi
					else
						echo "Failed to restore the action slot \"${updatedAB}\". "
					fi
				else
					echo "The backup directory \"${WebrootDirectoryPath}.bak\" to be removed did not exist. "
				fi
			else
				exitStatus=$((exitStatus | 2))
				echo "Failed to update or verify the web UI. "
				if [ -d "${WebrootDirectoryPath}.bak" ];
				then
					rm -rf "${WebrootDirectoryPath}" && mv -fT "${WebrootDirectoryPath}.bak" "${WebrootDirectoryPath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${WebrootDirectoryPath}" ];
					then
						echo "Successfully restored \"${WebrootDirectoryPath}.bak\" to \"${WebrootDirectoryPath}\". "
					else
						echo "Failed to restore \"${WebrootDirectoryPath}.bak\" to \"${WebrootDirectoryPath}\". "
					fi
				else
					echo "The backup directory \"${WebrootDirectoryPath}.bak\" to be restored did not exist. "
				fi
			fi
		fi
	fi
else
	exitStatus=$((exitStatus | 2))
	echo "Failed to fetch the SHA-512 value of the latest ZIP file of the web UI. "
fi
echo ""

# Zygisk Traces (0b00X00) #
echo "# Zygisk Traces (0b00X00) #"
readonly ZygiskSolutionModuleId="zygisksu"
readonly ShamikoModuleId="zygisk_shamiko"
readonly ShamikoConfigurationDirectoryPath="${AdbDirectoryPath}/shamiko"
readonly ShamikoWhitelistConfigurationFileName="whitelist"
readonly ShamikoWhitelistConfigurationFilePath="${ShamikoConfigurationDirectoryPath}/${ShamikoWhitelistConfigurationFileName}"
readonly ZygiskAssistantModuleId="zygisk-assistant"
readonly NoHelloModuleId="zygisk_nohello"
readonly NoHelloConfigurationDirectoryPath="${AdbDirectoryPath}/nohello"
readonly NoHelloWhitelistConfigurationFileName="whitelist"
readonly NoHelloWhitelistConfigurationFilePath="${NoHelloConfigurationDirectoryPath}/${NoHelloWhitelistConfigurationFileName}"
readonly ZygiskNextConfigurationDirectoryPath="${AdbDirectoryPath}/zygisksu"
readonly ZygiskNextDenylistPolicyConfigurationFileName="denylist_policy"
readonly ZygiskNextDenylistPolicyConfigurationFilePath="${ZygiskNextConfigurationDirectoryPath}/${ZygiskNextDenylistPolicyConfigurationFileName}"
readonly ZygiskNextDenylistEnforceConfigurationFileName="denylist_enforce"
readonly ZygiskNextDenylistEnforceConfigurationFilePath="${ZygiskNextConfigurationDirectoryPath}/${ZygiskNextDenylistEnforceConfigurationFileName}"
readonly RezygiskConfigurationDirectoryPath="${AdbDirectoryPath}/rezygisk"
readonly NeozygiskConfigurationDirectoryPath="${AdbDirectoryPath}/neozygisk"
readonly BuiltInZygiskFilePath="${AdbDirectoryPath}/magisk/zygisk"

isModuleInstalled()
{
	moduleInstallationDirectoryPath="${ModuleDirectoryPath}/$1"
	if [ -d "${moduleInstallationDirectoryPath}" ];
	then
		modulePropFileName="module.prop"
		modulePropFilePath="${moduleInstallationDirectoryPath}/${modulePropFileName}"
		if [ -f "${modulePropFilePath}" ];
		then
			if grep -q "^id=$1\$" "${modulePropFilePath}";
			then
				grep "^name=" "${modulePropFilePath}" | cut -d '=' -f2
				return ${EXIT_SUCCESS}
			fi
		fi
	fi
	return ${EXIT_FAILURE}
}

isMagiskDelta()
{
	case "${MAGISK_VER}" in
		*-kitsune|*-delta)
			return ${EXIT_SUCCESS}
			;;
		*)
			return ${EXIT_FAILURE}
			;;
	esac
}

if znctl status 2>/dev/null | grep -qF "inject_state:1";
then
	znctlStatus="1"
else
	znctlStatus="0"
fi
if [ "${ZYGISK_ENABLED}" = "1" ] || [ "${znctlStatus}" = "1" ];
then
	zygiskSolutionModuleName="$(isModuleInstalled "${ZygiskSolutionModuleId}")"
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "The Zygisk solution was implemented by ${zygiskSolutionModuleName}. "
		toBeWritten="2"
		if isModuleInstalled "${ShamikoModuleId}" > /dev/null;
		then
			toBeWritten="0"
			echo "The Shamiko module was installed. "
			if [ "true" = "${APATCH}" ];
			then
				echo "Please kindly acknowledge that the Shamiko module does not work with Apatch. Please consider using ReZygisk + NoHello in Apatch. "
			elif isMagiskDelta;
			then
				echo "Please kindly acknowledge that the Shamiko module does not work with Magisk Delta. Please consider switching to Magisk Alpha or removing the Shamiko module. "
			fi
			mkdir -p "${ShamikoConfigurationDirectoryPath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${ShamikoConfigurationDirectoryPath}" ];
			then
				echo "Successfully prepared the Shamiko configuration directory \"${ShamikoConfigurationDirectoryPath}\". "
				if [ -f "${ShamikoWhitelistConfigurationFilePath}" ];
				then
					echo "The Shamiko whitelist configuration file \"${ShamikoWhitelistConfigurationFilePath}\" already existed. "
				else
					echo "The Shamiko whitelist configuration file \"${ShamikoWhitelistConfigurationFilePath}\" did not exist. "
					touch "${ShamikoWhitelistConfigurationFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ShamikoWhitelistConfigurationFilePath}" ];
					then
						echo "Successfully created the Shamiko whitelist configuration file \"${ShamikoWhitelistConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to create the Shamiko whitelist configuration file \"${ShamikoWhitelistConfigurationFilePath}\". "
					fi
				fi
			else
				echo "Failed to prepare the Shamiko configuration directory \"${ShamikoConfigurationDirectoryPath}\". "
			fi
		else
			echo "The Shamiko module was not installed. "
		fi
		if isModuleInstalled "${ZygiskAssistantModuleId}" > /dev/null;
		then
			if [ "0" = "${toBeWritten}" ];
			then
				if [ "true" != "${APATCH}" ] && ! isMagiskDelta;
				then
					echo "The Zygisk Assistant module was installed while the Shamiko module was installed. Please consider only using the Shamiko module in your environment. "
				else
					echo "The Zygisk Assistant module was installed while the Shamiko module was installed. Please consider only using the Zygisk Assistant module in your environment. "
				fi
			else
				echo "The Zygisk Assistant module was installed. "
			fi
		else
			echo "The Zygisk Assistant module was not installed. "
		fi
		if isModuleInstalled "${NoHelloModuleId}" > /dev/null;
		then
			if [ "0" = "${toBeWritten}" ];
			then
				if [ "true" != "${APATCH}" ] && ! isMagiskDelta;
				then
					echo "The NoHello module was installed while the Shamiko or the Zygisk Assistant module was installed, which can cause compatibility issues. Please consider only using the Shamiko module in your environment. "
				else
					echo "The NoHello module was installed while the Shamiko or the Zygisk Assistant module was installed, which can cause compatibility issues. Please consider only using the NoHello module in your environment. "
				fi
			else
				echo "The NoHello module was installed. "
			fi
			mkdir -p "${NoHelloConfigurationDirectoryPath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${NoHelloConfigurationDirectoryPath}" ];
			then
				echo "Successfully prepared the NoHello configuration directory \"${NoHelloConfigurationDirectoryPath}\". "
				if [ -f "${NoHelloWhitelistConfigurationFilePath}" ];
				then
					echo "The NoHello whitelist configuration file \"${NoHelloWhitelistConfigurationFilePath}\" already existed. "
				else
					echo "The NoHello whitelist configuration file \"${NoHelloWhitelistConfigurationFilePath}\" did not exist. "
					touch "${NoHelloWhitelistConfigurationFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${NoHelloWhitelistConfigurationFilePath}" ];
					then
						echo "Successfully created the NoHello whitelist configuration file \"${NoHelloWhitelistConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to create the NoHello whitelist configuration file \"${NoHelloWhitelistConfigurationFilePath}\". "
					fi
				fi
			else
				echo "Failed to prepare the NoHello configuration directory \"${NoHelloConfigurationDirectoryPath}\". "
			fi
		else
			echo "The NoHello module was not installed. "
		fi
		if [ "Zygisk Next" = "${zygiskSolutionModuleName}" ];
		then
			mkdir -p "${ZygiskNextConfigurationDirectoryPath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${ZygiskNextConfigurationDirectoryPath}" ];
			then
				echo "Successfully prepared the Zygisk Next configuration directory \"${ZygiskNextConfigurationDirectoryPath}\". "
				if [ -f "${ZygiskNextDenylistPolicyConfigurationFilePath}" ] && [ "1" = "$(cat "${ZygiskNextDenylistPolicyConfigurationFilePath}")" ];
				then
					echo "The Zygisk Next denylist policy configuration file \"${ZygiskNextDenylistPolicyConfigurationFilePath}\" is already configured. "
				else
					echo "The Zygisk Next denylist policy configuration file \"${ZygiskNextDenylistPolicyConfigurationFilePath}\" was not configured. "
					printf '%s' "1" > "${ZygiskNextDenylistPolicyConfigurationFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ZygiskNextDenylistPolicyConfigurationFilePath}" ];
					then
						echo "Successfully wrote \"1\" to the Zygisk Next denylist policy configuration file \"${ZygiskNextDenylistPolicyConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to write \"1\" to the Zygisk Next denylist policy configuration file \"${ZygiskNextDenylistPolicyConfigurationFilePath}\". "
					fi
				fi
				if [ -f "${ZygiskNextDenylistEnforceConfigurationFilePath}" ] && [ "${toBeWritten}" = "$(cat "${ZygiskNextDenylistEnforceConfigurationFilePath}")" ];
				then
					echo "The Zygisk Next denylist enforce configuration file \"${ZygiskNextDenylistEnforceConfigurationFilePath}\" is already configured. "
				else
					echo "The Zygisk Next denylist enforce configuration file \"${ZygiskNextDenylistEnforceConfigurationFilePath}\" was not configured. "
					printf '%s' "${toBeWritten}" > "${ZygiskNextDenylistEnforceConfigurationFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ZygiskNextDenylistEnforceConfigurationFilePath}" ];
					then
						echo "Successfully wrote \"${toBeWritten}\" to the Zygisk Next denylist enforce configuration file \"${ZygiskNextDenylistEnforceConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to write \"${toBeWritten}\" to the Zygisk Next denylist enforce configuration file \"${ZygiskNextDenylistEnforceConfigurationFilePath}\". "
					fi
				fi
			else
				echo "Failed to prepare the Zygisk Next configuration directory \"${ZygiskNextConfigurationDirectoryPath}\". "
			fi
			if [ -d "${RezygiskConfigurationDirectoryPath}" ];
			then
				echo "The ReZygisk configuration directory exists while the Zygisk Next is using. Please consider removing the ReZygisk configuration directory. "
			fi
			if [ -d "${NeozygiskConfigurationDirectoryPath}" ];
			then
				echo "The NeoZygisk configuration directory exists while the Zygisk Next is using. Please consider removing the NeoZygisk configuration directory. "
			fi
		elif [ "ReZygisk" = "${zygiskSolutionModuleName}" ];
		then
			if [ -d "${ZygiskNextConfigurationDirectoryPath}" ];
			then
				echo "The Zygisk Next configuration directory exists while the ReZygisk is using. Please consider removing the Zygisk Next configuration directory. "
			fi
			if [ -d "${NeozygiskConfigurationDirectoryPath}" ];
			then
				echo "The NeoZygisk configuration directory exists while the ReZygisk is using. Please consider removing the NeoZygisk configuration directory. "
			fi
		elif [ "NeoZygisk" = "${zygiskSolutionModuleName}" ];
		then
			if [ -d "${ZygiskNextConfigurationDirectoryPath}" ];
			then
				echo "The Zygisk Next configuration directory exists while the NeoZygisk is using. Please consider removing the Zygisk Next configuration directory. "
			fi
			if [ -d "${RezygiskConfigurationDirectoryPath}" ];
			then
				echo "The ReZygisk configuration directory exists while the NeoZygisk is using. Please consider removing the ReZygisk configuration directory. "
			fi
			if isModuleInstalled "${ShamikoModuleId}" > /dev/null;
			then
				if [ "true" = "${APATCH}" ];
				then
					echo "The Shamiko module does not work with Apatch or NeoZygisk. Please consider removing this module and switching to ReZygisk + NoHello. "
				else
					echo "The Shamiko module does not work with NeoZygisk. Please consider either switching to Zygisk Next or removing this module. "
				fi
			fi
			if isModuleInstalled "${NoHelloModuleId}" > /dev/null;
			then
				echo "The NoHello module does not work with NeoZygisk. Please consider either switching to ReZygisk or removing this module. "
			fi
		fi
	elif [ -f "${BuiltInZygiskFilePath}" ];
	then
		echo "The Zygisk solution was implemented by Magisk built-in Zygisk. "
	else
		echo "The Zygisk was enabled but the implementation was unknown. "
	fi
else
	echo "The Zygisk was not enabled. "
fi
echo ""

# Generation (0b0X000) #
echo "# Generation (0b0X000) #"
if [ -n "${EXTERNAL_STORAGE}" ];
then
	readonly GenerationOutputDirectoryPath="${EXTERNAL_STORAGE}/Download/.${ModuleName}"
else
	readonly GenerationOutputDirectoryPath="/sdcard/Download/.${ModuleName}"
fi
readonly TrickyStoreConfigurationDirectoryPath="${AdbDirectoryPath}/tricky_store"
readonly TrickyStoreTargetFileName="target.txt"
readonly TrickyStoreTargetFilePath="${TrickyStoreConfigurationDirectoryPath}/${TrickyStoreTargetFileName}"
readonly TEESimulatorConfigurationFilePath="${AdbDirectoryPath}/teesim/config.json"
readonly OhMyKeymintInjectorFilePath="${AdbDirectoryPath}/omk/omkdata/injector.toml"
readonly DatabaseFileName="database.json"
readonly DatabaseFilePath="${WebrootDirectoryPath}/${DatabaseFileName}"
readonly HmaV92WhitelistConfigurationFileName=".hmaV92WhitelistConfiguration.json"
readonly HmaV92WhitelistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaV92WhitelistConfigurationFileName}"
readonly HmaV92BlacklistConfigurationFileName=".hmaV92BlacklistConfiguration.json"
readonly HmaV92BlacklistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaV92BlacklistConfigurationFileName}"
readonly HmaV93WhitelistConfigurationFileName=".hmaV93WhitelistConfiguration.json"
readonly HmaV93WhitelistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaV93WhitelistConfigurationFileName}"
readonly HmaV93BlacklistConfigurationFileName=".hmaV93BlacklistConfiguration.json"
readonly HmaV93BlacklistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaV93BlacklistConfigurationFileName}"
readonly HmaossV93WhitelistConfigurationFileName=".hmaossV93WhitelistConfiguration.json"
readonly HmaossV93WhitelistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaossV93WhitelistConfigurationFileName}"
readonly HmaossV93BlacklistConfigurationFileName=".hmaossV93BlacklistConfiguration.json"
readonly HmaossV93BlacklistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaossV93BlacklistConfigurationFileName}"
readonly HmaossV94WhitelistConfigurationFileName=".hmaossV94WhitelistConfiguration.json"
readonly HmaossV94WhitelistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaossV94WhitelistConfigurationFileName}"
readonly HmaossV94BlacklistConfigurationFileName=".hmaossV94BlacklistConfiguration.json"
readonly HmaossV94BlacklistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaossV94BlacklistConfigurationFileName}"
readonly HmaossV95WhitelistConfigurationFileName=".hmaossV95WhitelistConfiguration.json"
readonly HmaossV95WhitelistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaossV95WhitelistConfigurationFileName}"
readonly HmaossV95BlacklistConfigurationFileName=".hmaossV95BlacklistConfiguration.json"
readonly HmaossV95BlacklistConfigurationFilePath="${GenerationOutputDirectoryPath}/${HmaossV95BlacklistConfigurationFileName}"
readonly PathTesterFileName=".pathTester.sh"
readonly PathTesterFilePath="${GenerationOutputDirectoryPath}/${PathTesterFileName}"
readonly DefaultReadTimeout=5
readonly TmpDirectoryPath="/data/local/tmp"
readonly VK_UP=38
readonly VK_DOWN=40
readonly VK_POWER=13
readonly VK_SCREEN=20
readonly LargerOldScanningScope="/data"
readonly SmallerOldScanningScope="/data/misc"
gapTime=0

generate()
{
	set -- -i "${DatabaseFilePath}" -l "Info" -oa92w "${HmaV92WhitelistConfigurationFilePath}" -oa92b "${HmaV92BlacklistConfigurationFilePath}" -oa93w "${HmaV93WhitelistConfigurationFilePath}" -oa93b "${HmaV93BlacklistConfigurationFilePath}" -os93w "${HmaossV93WhitelistConfigurationFilePath}" -os93b "${HmaossV93BlacklistConfigurationFilePath}" -os94w "${HmaossV94WhitelistConfigurationFilePath}" -os94b "${HmaossV94BlacklistConfigurationFilePath}" -os95w "${HmaossV95WhitelistConfigurationFilePath}" -os95b "${HmaossV95BlacklistConfigurationFilePath}" -op "${PathTesterFilePath}"
	if [ "true" = "${tFlag}" ];
	then
		set -- "$@" -ot "${TrickyStoreTargetFilePath}"
	fi
	if [ "true" = "${cFlag}" ];
	then
		set -- "$@" -ic "${TEESimulatorConfigurationFilePath}" -oc "${TEESimulatorConfigurationFilePath}"
	fi
	if [ "true" = "${iFlag}" ];
	then
		set -- "$@" -ii "${OhMyKeymintInjectorFilePath}" -oi "${OhMyKeymintInjectorFilePath}"
	fi
	"${CPPBinaryFilePath}" "$@"
}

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

if [ -d "${TrickyStoreConfigurationDirectoryPath}" ];
then
	tFlag="true"
else
	tFlag="false"
fi
if [ -f "${TEESimulatorConfigurationFilePath}" ];
then
	cFlag="true"
else
	cFlag="false"
fi
if [ -f "${OhMyKeymintInjectorFilePath}" ];
then
	iFlag="true"
else
	iFlag="false"
fi
if [ "$((exitStatus & 2))" -ne "${EXIT_SUCCESS}" ];
then
	echo "The updating of the \`\`${CPPBinaryFilePath}\`\` or the \`\`${DatabaseFilePath}\`\` might fail. This will use the cached database to generate the structured data formats. "
fi
if chmod "${ExecutionPermission}" "${CPPBinaryFilePath}";
then
	echo "Successfully made \"${CPPBinaryFilePath}\" temporarily executable. "
	generate
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		if [ -f "${HmaV92WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v92 whitelist configuration JSON file \"${HmaV92WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v92 whitelist configuration JSON file \"${HmaV92WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaV92BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v92 blacklist configuration JSON file \"${HmaV92BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v92 blacklist configuration JSON file \"${HmaV92BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaV93WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v93 whitelist configuration JSON file \"${HmaV93WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v93 whitelist configuration JSON file \"${HmaV93WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaV93BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v93 blacklist configuration JSON file \"${HmaV93BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v93 blacklist configuration JSON file \"${HmaV93BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaossV93WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v93 whitelist configuration JSON file \"${HmaossV93WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v93 whitelist configuration JSON file \"${HmaossV93WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaossV93BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v93 blacklist configuration JSON file \"${HmaossV93BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v93 blacklist configuration JSON file \"${HmaossV93BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaossV94WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v94 whitelist configuration JSON file \"${HmaossV94WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v94 whitelist configuration JSON file \"${HmaossV94WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaossV94BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v94 blacklist configuration JSON file \"${HmaossV94BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v94 blacklist configuration JSON file \"${HmaossV94BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaossV95WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v95 whitelist configuration JSON file \"${HmaossV95WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v95 whitelist configuration JSON file \"${HmaossV95WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${HmaossV95BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v95 blacklist configuration JSON file \"${HmaossV95BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v95 blacklist configuration JSON file \"${HmaossV95BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${PathTesterFilePath}" ];
		then
			echo "Successfully generated the path tester shell script file \"${PathTesterFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the path tester shell script file \"${PathTesterFilePath}\". "
		fi
		if [ "true" = "${tFlag}" ];
		then
			if [ -f "${TrickyStoreTargetFilePath}" ] && [ "$(stat -c %Y "${TrickyStoreTargetFilePath}")" -ge "${StartTime%%.*}" ];
			then
				echo "Successfully generated the Tricky Store target text file \"${TrickyStoreTargetFilePath}\"."
			else
				exitStatus=$((exitStatus | 8))
				echo "Failed to generate the Tricky Store target text file \"${TrickyStoreTargetFilePath}\"."
			fi
		fi
		if [ "true" = "${cFlag}" ];
		then
			if [ -f "${TEESimulatorConfigurationFilePath}" ] && [ "$(stat -c %Y "${TEESimulatorConfigurationFilePath}")" -ge "${StartTime%%.*}" ];
			then
				echo "Successfully updated the TEESimulator configuration JSON file \"${TEESimulatorConfigurationFilePath}\"."
			else
				exitStatus=$((exitStatus | 8))
				echo "Failed to update the TEESimulator configuration JSON file \"${TEESimulatorConfigurationFilePath}\"."
			fi
		fi
		if [ "true" = "${iFlag}" ];
		then
			if [ -f "${OhMyKeymintInjectorFilePath}" ] && [ "$(stat -c %Y "${OhMyKeymintInjectorFilePath}")" -ge "${StartTime%%.*}" ];
			then
				echo "Successfully updated the OhMyKeymint injector TOML file \"${OhMyKeymintInjectorFilePath}\"."
			else
				exitStatus=$((exitStatus | 8))
				echo "Failed to update the OhMyKeymint injector TOML file \"${OhMyKeymintInjectorFilePath}\"."
			fi
		fi
	else
		exitStatus=$((exitStatus | 8))
		echo "Failed to generate the structured data formats. "
	fi
	if chmod "${FilePermission}" "${CPPBinaryFilePath}";
	then
		echo "Successfully set the permission of \"${CPPBinaryFilePath}\" to ${FilePermission}. "
	else
		echo "Failed to set the permission of \"${CPPBinaryFilePath}\" to ${FilePermission}. "
	fi
else
	exitStatus=$((exitStatus | 8))
	echo "Failed to make \"${CPPBinaryFilePath}\" temporarily executable. "
fi
if [ "$#" -ge 1 ];
then
	keyCode="$1"
else
	echo "Please press the [+] or [-] key in ${DefaultReadTimeout} seconds if you want to perform the local scanning (\`\`/data\`\`). Otherwise, you may touch the screen to skip the timing. "
	startGapTime=$(date '+%s.%N')
	getTheKeyPressed
	keyCode=$?
	endGapTime=$(date '+%s.%N')
	gapTime="$(computeTimeDelta "${endGapTime}" "${startGapTime}")"
fi
if [ "${VK_UP}" -eq "${keyCode}" ] || [ "${VK_DOWN}" -eq "${keyCode}" ];
then
	oldConfigurationDirectoryCount=0
	removedOldConfigurationDirectoryCount=0
	echo "Removing old configuration directories of HMA and its variants. "
	while IFS= read -r oldConfigurationDirectoryPath;
	do
		[ -z "${oldConfigurationDirectoryPath}" ] && continue
		if [ -e "${oldConfigurationDirectoryPath}/config.json" ] && [ -d "${oldConfigurationDirectoryPath}/log" ];
		then
			oldConfigurationDirectoryCount=$((oldConfigurationDirectoryCount + 1))
			if rm -rf "${oldConfigurationDirectoryPath}";
			then
				removedOldConfigurationDirectoryCount=$((removedOldConfigurationDirectoryCount + 1))
				echo "[${removedOldConfigurationDirectoryCount}/${oldConfigurationDirectoryCount}] Successfully removed \"${oldConfigurationDirectoryPath}\" (L). "
			else
				echo "[${removedOldConfigurationDirectoryCount}/${oldConfigurationDirectoryCount}] Failed to remove \"${oldConfigurationDirectoryPath}\" (L). "
			fi
		fi
	done <<EOF
$(find "${LargerOldScanningScope}" -type d \( -name "*h_m_a_l*" -o -name "*hma*" -o -name "*hma1*" -o -name "hmal*" \) 2>/dev/null)
EOF
	while IFS= read -r oldConfigurationDirectoryPath;
	do
		[ -z "${oldConfigurationDirectoryPath}" ] && continue
		if [ -z "$(ls -A "${oldConfigurationDirectoryPath}" 2>/dev/null)" ];
		then
			oldConfigurationDirectoryCount=$((oldConfigurationDirectoryCount + 1))
			if rm -rf "${oldConfigurationDirectoryPath}";
			then
				removedOldConfigurationDirectoryCount=$((removedOldConfigurationDirectoryCount + 1))
				echo "[${removedOldConfigurationDirectoryCount}/${oldConfigurationDirectoryCount}] Successfully removed \"${oldConfigurationDirectoryPath}\" (S). "
			else
				echo "[${removedOldConfigurationDirectoryCount}/${oldConfigurationDirectoryCount}] Failed to remove \"${oldConfigurationDirectoryPath}\" (S). "
			fi
		fi
	done <<EOF
$(find "${SmallerOldScanningScope}" -mindepth 2 -type d \( -name "*h_m_a_l*" -o -name "*hma*" -o -name "*hma1*" -o -name "hmal*" \) 2>/dev/null)
EOF
	if [ "${oldConfigurationDirectoryCount}" -ge 2 ];
	then
		echo "Found ${oldConfigurationDirectoryCount} old configuration directories of HMA and its variants in the \"${LargerOldScanningScope}\" directory, with ${removedOldConfigurationDirectoryCount} removed successfully. "
	elif [ "${oldConfigurationDirectoryCount}" -eq 1 ];
	then
		echo "Found 1 old configuration directory of HMA or its variants in the \"${LargerOldScanningScope}\" directory, with ${removedOldConfigurationDirectoryCount} removed successfully. "
	else
		echo "No old configuration directories of HMA or its variants were found. "
	fi
fi
echo ""

# Shell (0bX0000) #
echo "# Shell (0bX0000) #"
readonly SensitiveApplications="com.google.android.contactkeys com.google.android.safetycore com.google.android.verifier"
readonly PoliciesToBeDeleted="hidden_api_policy hidden_api_policy_p_apps hidden_api_policy_pre_p_apps hidden_api_blacklist_exemptions"
readonly PropertiesToBeSet="ro.boot.vbmeta.device_state:locked ro.boot.verifiedbootstate:green vendor.boot.secboot:enabled"
readonly PropertiesToExist="ro.boot.vbmeta.avb_version ro.boot.vbmeta.hash_alg ro.boot.vbmeta.size ro.boot.vbmeta.digest"
readonly PropertiesToBeDeleted="persist.sys.vold_app_data_isolation_enabled persist.zygote.app_data_isolation"
readonly BannedSubStrings="-AICP -arter97 -blu_spark -CAF -cm- -crDroid -crdroid -CyanogenMod -Deathly -EAS- -eas- -ElementalX -Elite -franco -hadesKernel -Lineage- -lineage- -LineageOS -lineageos -mokee -MoRoKernel -Noble -Optimus -SlimRoms -Sultan -sultan"
readonly SourceXMLFilePath="/etc/compatconfig/services-platform-compat-config.xml"
readonly ModuleSystemDirectoryName="system"
readonly ModuleSystemDirectoryPath="${ModuleSystemDirectoryName}"
readonly TargetXMLFilePath="${ModuleSystemDirectoryPath}${SourceXMLFilePath}"

checkAlreadyMounted()
{
	for possibleModuleDirectoryPath in "$@";
	do
		[ -d "${possibleModuleDirectoryPath}" ] || continue
		for singleModuleDirectoryPath in "${possibleModuleDirectoryPath}"/*;
		do
			[ -d "${singleModuleDirectoryPath}" ] || continue
			[ "$(basename -- "${singleModuleDirectoryPath}")" != "${ModuleID}" ] || continue
			singleModuleSystemDirectoryPath="${singleModuleDirectoryPath}/${ModuleSystemDirectoryName}"
			if [ -d "${singleModuleSystemDirectoryPath}" ] && [ -n "$(ls -A "${singleModuleSystemDirectoryPath}" 2>/dev/null)" ];
			then
				return ${EXIT_SUCCESS}
			fi
		done
	done
	return ${EXIT_FAILURE}
}

echo "The sensitive applications are being handled. "
sensitiveApplicationCount=0
disabledSensitiveApplicationCount=0
packageList="$(pm list packages | sed 's/^package://')"
for sensitiveApplication in ${SensitiveApplications}
do
	if echo "${packageList}" | grep -qF "${sensitiveApplication}";
	then
		sensitiveApplicationCount=$((sensitiveApplicationCount + 1))
		if pm disable "${sensitiveApplication}" >/dev/null 2>&1;
		then
			disabledSensitiveApplicationCount=$((disabledSensitiveApplicationCount + 1))
			echo "- The sensitive application \"${sensitiveApplication}\" was detected, which has been disabled. "
		else
			exitStatus=$((exitStatus | 16))
			echo "- The sensitive application \"${sensitiveApplication}\" was detected, which failed to be disabled. "
		fi
	fi
done
unset packageList
unset sensitiveApplication 2>/dev/null || true
if [ "${sensitiveApplicationCount}" -ge 1 ];
then
	echo "Successfully disabled ${disabledSensitiveApplicationCount} / ${sensitiveApplicationCount} sensitive application(s). "
else
	echo "No sensitive applications were found. "
fi
echo "The policies are being handled. "
for policyToBeDeleted in ${PoliciesToBeDeleted}
do
	policyDeletionStandardOutput="$(settings delete global "${policyToBeDeleted}" 2>&1)"
	policyDeletionExitStatus=$?
	if [ "${EXIT_SUCCESS}" -eq "${policyDeletionExitStatus}" ] && echo "${policyDeletionStandardOutput}" | grep -qE '^Deleted (0|[1-9][0-9]*) rows?$';
	then
		echo "- Successfully deleted the global policy \`\`${policyToBeDeleted}\`\` with $(echo "${policyDeletionStandardOutput}" | grep -oE '(0|[1-9][0-9]*)') row(s) deleted (${policyDeletionExitStatus}). "
	else
		exitStatus=$((exitStatus | 16))
		echo "- Failed to delete the global policy \`\`${policyToBeDeleted}\`\` (${policyDeletionExitStatus}). "
	fi
	unset policyDeletionStandardOutput
	unset policyDeletionExitStatus
done
unset policyToBeDeleted 2>/dev/null || true
echo "The properties are being handled. "
for propertyKeyValue in ${PropertiesToBeSet}
do
	propertyKey="$(echo "${propertyKeyValue}" | cut -d ':' -f1)"
	propertyValue="$(echo "${propertyKeyValue}" | cut -d ':' -f2)"
	propertyGettingStandardOutput="$(getprop "${propertyKey}")"
	propertyGettingExitStatus=$?
	if [ "${EXIT_SUCCESS}" -eq "${propertyGettingExitStatus}" ] && [ "${propertyGettingStandardOutput}" = "${propertyValue}" ];
	then
		echo "- The value of \`\`${propertyKey}\`\` was \"${propertyGettingStandardOutput}\", which was proper. "
	else
		resetprop "${propertyKey}" "${propertyValue}"
		propertyResettingExitStatus=$?
		if [ "${EXIT_SUCCESS}" -eq "${propertyResettingExitStatus}" ] && [ "$(getprop "${propertyKey}")" = "${propertyValue}" ];
		then
			echo "- The value of \`\`${propertyKey}\`\` was \"${propertyGettingStandardOutput}\", which should be and successfully be set to \"${propertyValue}\". "
		else
			exitStatus=$((exitStatus | 16))
			echo "- The value of \`\`${propertyKey}\`\` was \"${propertyGettingStandardOutput}\", which should be but failed to be set to \"${propertyValue}\". "
		fi
	fi
	unset propertyKey
	unset propertyValue
	unset propertyGettingStandardOutput
	unset propertyGettingExitStatus
done
unset propertyKeyValue 2>/dev/null || true
if [ "${androidMajorVersion}" -ge 12 ] && ! getprop "remote_provisioning.hostname" | grep -qE '^([0-9A-Za-z]([0-9A-Za-z-]{0,61}[0-9A-Za-z])?\.)+[A-Za-z]{2,}$';
then
	resetprop "remote_provisioning.hostname" "remoteprovisioning.googleapis.com"
	if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ "$(getprop "remote_provisioning.hostname")" = "remoteprovisioning.googleapis.com" ];
	then
		echo "- Successfully set the value of \`\`remote_provisioning.hostname\`\` to \"remoteprovisioning.googleapis.com\". "
	else
		exitStatus=$((exitStatus | 16))
		echo "- Failed to set the value of \`\`remote_provisioning.hostname\`\` to \"remoteprovisioning.googleapis.com\". "
	fi
fi
propertyToExistFlag=${EXIT_SUCCESS} # will be used to judge whether the VBMeta Fixer module should be installed
for propertyToExist in ${PropertiesToExist}
do
	if [ -z "$(getprop "${propertyToExist}")" ];
	then
		propertyToExistFlag=${EXIT_FAILURE}
		exitStatus=$((exitStatus | 16))
		echo "- The property \`\`${propertyToExist}\`\` did not exist or its value was empty, which was abnormal. "
	fi
done
unset propertyToExist 2>/dev/null || true
for propertyToBeDeleted in ${PropertiesToBeDeleted}
do
	resetprop -d -p "${propertyToBeDeleted}"
	if resetprop "${propertyToBeDeleted}" >/dev/null 2>&1;
	then
		exitStatus=$((exitStatus | 16))
		echo "- Failed to persistently remove the isolation property \`\`${propertyToBeDeleted}\`\`. "
	else
		echo "- Successfully persistently removed the isolation property \`\`${propertyToBeDeleted}\`\`. "
	fi
done
for propertyToBeDeleted in $(resetprop | grep -E '^\[persist\.[^]]*(entryhooks|pihook|pixelprops|spoof)' | sed -n 's/^\[\([^]]*\)\].*/\1/p');
do
	resetprop -d -p "${propertyToBeDeleted}"
	if resetprop "${propertyToBeDeleted}" >/dev/null 2>&1;
	then
		exitStatus=$((exitStatus | 16))
		echo "- Failed to persistently remove the custom ROM property \`\`${propertyToBeDeleted}\`\`. "
	else
		echo "- Successfully persistently removed the custom ROM property \`\`${propertyToBeDeleted}\`\`. "
	fi
done
unset propertyToBeDeleted 2>/dev/null || true
if [ "${propertyToExistFlag}" -ne "${EXIT_SUCCESS}" ];
then
	if [ "true" = "${KSU}" ] || [ "true" = "${APATCH}" ];
	then
		echo "Missing properties, please install the latest [VBMeta Fixer](https://github.com/reveny/Android-VBMeta-Fixer) module as a system module. "
	else
		echo "Missing properties, please install the latest [VBMeta Fixer](https://github.com/reveny/Android-VBMeta-Fixer) module. "
	fi
fi
if [ "true" = "${KSU}" ] && command -v ksud >/dev/null 2>&1;
then
	echo "Configuring features via \`\`ksud\`\`. "
	ksud feature set adb_root 0 >/dev/null 2>&1
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "- Successfully disabled the \`\`adb_root\`\` feature. "
	else
		exitStatus=$((exitStatus | 16))
		echo "- Failed to disable the \`\`adb_root\`\` feature. "
	fi
	ksud feature set selinux_hide 1 >/dev/null 2>&1
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "- Successfully enabled the \`\`selinux_hide\`\` feature. "
	else
		exitStatus=$((exitStatus | 16))
		echo "- Failed to enable the \`\`selinux_hide\`\` feature. "
	fi
fi
bannedSubStringFoundFlag=${EXIT_SUCCESS}
kernelVersion="$(uname -r)"
for bannedSubString in ${BannedSubStrings}
do
	case "${kernelVersion}" in
		*"${bannedSubString}"*)
			bannedSubStringFoundFlag=${EXIT_FAILURE}
			echo "Found the banned substring \"${bannedSubString}\" in the kernel version \"${kernelVersion}\". "
			break
			;;
	esac
done
unset bannedSubString 2>/dev/null || true
if [ "${EXIT_SUCCESS}" -eq "${bannedSubStringFoundFlag}" ];
then
	echo "No banned substrings were found in the kernel version \"${kernelVersion}\". "
fi
if [ "release-keys" = "$(getprop ro.build.tags)" ];
then
	echo "The ROM is already signed with release keys. "
else
	echo "Please ask the ROM developers to sign the ROM with release keys. "
fi
if [ "user" = "$(getprop ro.build.type)" ];
then
	echo "The build type is already \`\`user\`\`. "
else
	echo "Please ask the ROM developers to build the ROM as \`\`user\`\` type. "
fi
if checkAlreadyMounted "${ModuleDirectoryPath}" "${ModuleUpdateDirectoryPath}";
then
	echo "Found one or more other modules including a \`\`system\`\` directory. "
	if [ -s "${SourceXMLFilePath}" ];
	then
		if grep -qF 'enableAfterTargetSdk="0" id="143937733"' "${SourceXMLFilePath}";
		then
			echo "The current \"${SourceXMLFilePath}\" is already a replaced one. "
		else
			echo "Generating replacement, the \"${SourceXMLFilePath}\" will be replaced after the device reboots. "
			targetXMLDirectoryPath="$(dirname "${TargetXMLFilePath}")"
			if mkdir -p "${targetXMLDirectoryPath}";
			then
				echo "Successfully created the directory \"${targetXMLDirectoryPath}\". "
				if sed 's/\(enableAfterTargetSdk="\)[0-9][0-9]*\(" id="143937733"\)/\10\2/g' "${SourceXMLFilePath}" > "${TargetXMLFilePath}" && [ -f "${TargetXMLFilePath}" ];
				then
					echo "Successfully generated \"${TargetXMLFilePath}\". "
				else
					exitStatus=$((exitStatus | 16))
					echo "Failed to generate \"${TargetXMLFilePath}\". "
				fi
			else
				exitStatus=$((exitStatus | 16))
				echo "Failed to create the directory \"${targetXMLDirectoryPath}\". "
			fi
		fi
	else
		echo "The \"${SourceXMLFilePath}\" did not exist or was found to be empty. "
		rm -rf "${ModuleSystemDirectoryPath}"
		if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ ! -e "${ModuleSystemDirectoryPath}" ];
		then
			echo "Successfully removed the \`\`system\`\` directory under this module. "
		else
			exitStatus=$((exitStatus | 16))
			echo "Failed to remove the \`\`system\`\` directory under this module. "
		fi
	fi
else
	echo "No other modules include a \`\`system\`\` directory. "
	rm -rf "${ModuleSystemDirectoryPath}"
	if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ ! -e "${ModuleSystemDirectoryPath}" ];
	then
		echo "Successfully removed the \`\`system\`\` directory under this module. "
	else
		exitStatus=$((exitStatus | 16))
		echo "Failed to remove the \`\`system\`\` directory under this module. "
	fi
fi
if [ "${androidMajorVersion}" -ge 10 ];
then
	settings put global show_hidden_icon_apps_enabled 0
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "Successfully enabled the feature of hiding desktop icons (Android ${androidMajorVersion}). "
	else
		echo "Failed to enable the feature of hiding desktop icons (Android ${androidMajorVersion}). "
	fi
fi
if [ "$(getenforce)" = "Enforcing" ];
then
	echo "SELinux is already enforcing. "
else
	setenforce enforcing
	if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ "$(getenforce)" = "Enforcing" ];
	then
		echo "SELinux was not enforcing, which has been set to enforcing. "
	else
		echo "SELinux was not enforcing, but failed to set it to enforcing. "
	fi
fi
echo ""

# Exit #
readonly VariableFileName="variables.log"
readonly VariableFilePath="${GenerationOutputDirectoryPath}/${VariableFileName}"
readonly EndTime="$(date '+%s.%N')"

timeDelta="$(computeTimeDelta "${EndTime}" "${StartTime}")"
timeDelta="$(computeTimeDelta "${timeDelta}" "${gapTime}")"
mkdir -p "${GenerationOutputDirectoryPath}"
set > "${VariableFilePath}"
setBypasserPermissions
if [ "$?" -eq "${EXIT_SUCCESS}" ];
then
	echo "Successfully set permissions. "
else
	exitStatus=$((exitStatus | ${EXIT_FAILURE}))
	echo "Failed to set permissions. "
fi
clearCaches
if [ "$?" -eq "${EXIT_SUCCESS}" ];
then
	echo "Successfully cleared caches. "
else
	exitStatus=$((exitStatus | ${EXIT_FAILURE}))
	echo "Failed to clear caches. "
fi
echo "Finished executing the \`\`${CurrentScriptFileName}\`\` in ${timeDelta} second(s) (${exitStatus}). "
if [ "true" = "${pauseFlag}" ];
then
	echo "Please press the [+] or [-] key to exit. "
	keyCode=${EXIT_SUCCESS}
	while [ "${VK_UP}" -ne "${keyCode}" ] && [ "${VK_DOWN}" -ne "${keyCode}" ]
	do
		keyMessage="$(getTheKeyPressed)"
		keyCode=$?
	done
fi
exit ${exitStatus}

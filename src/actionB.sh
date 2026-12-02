#!/system/bin/sh
exitStatus=${EXIT_SUCCESS}

# Welcome (0b0000X) #
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly EOF=255
readonly moduleName="Bypasser"
readonly moduleDirectoryPath="$(dirname "$0")"
readonly moduleID="bypasser"
readonly DefaultAndroidVersion=17
readonly AdbDirectoryPath="/data/adb"
readonly KSUDirectoryPath="${AdbDirectoryPath}/ksu"
readonly ApatchDirectoryPath="${AdbDirectoryPath}/ap"
readonly MagiskDirectoryPath="${AdbDirectoryPath}/magisk"
readonly MagiskVulnerabilityVersion=27007
readonly startTime=$(date '+%s.%N')

function clearCaches
{
	sync && echo 3 > /proc/sys/vm/drop_caches
	return $?
}

function setPermissions
{
	returnStatus=${EXIT_SUCCESS}
	if [ -n "$(find . -type d -exec chmod 555 {} \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f ! -name "*.sh" -exec chmod 444 {} \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f -name "*.sh" -exec chmod 544 {} \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if ! chown -R root:root ".";
	then
		returnStatus=${EXIT_FAILURE}
	fi
	return ${returnStatus}
}

echo "Welcome to the \`\`action.sh\`\` of the ${moduleName} rooting-layer system module! "
echo "The absolute path to this script slot is \"$(cd "$(dirname "$0")" && pwd)/$(basename "$0")\". "
clearCaches
if [ "$?" -eq "${EXIT_SUCCESS}" ];
then
	echo "Successfully cleared caches. "
else
	exitStatus=$((exitStatus | ${EXIT_FAILURE}))
	echo "Failed to clear caches. "
fi
chmod 755 "${moduleDirectoryPath}" && cd "${moduleDirectoryPath}"
if [[ "$?" -eq "${EXIT_SUCCESS}" && "$(basename -- "$(pwd)")" == "${moduleID}" ]];
then
	echo "The current working directory is \"$(pwd)\". "
	setPermissions
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "Successfully set permissions. "
	else
		exitStatus=$((exitStatus | ${EXIT_FAILURE}))
		echo "Failed to set permissions. "
	fi
else
	echo "The working directory \"$(pwd)\" is unexpected. "
	exitStatus=$((exitStatus | ${EXIT_FAILURE}))
fi
androidVersion="$(getprop ro.build.version.release)"
androidVersion="${androidVersion%%.*}"
if echo "${androidVersion}" | grep -qE '^[0-9]+$';
then
	echo "The Android major version is ${androidVersion}. "
else
	androidVersion=${DefaultAndroidVersion}
	echo "Failed to detect the Android major version, which has been defaulted to ${androidVersion}. "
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
if [[ "true" == "${BOOTMODE}" || -n "${bootMode}" ]];
then
	if [ -n "${bootMode}" ];
	then
		echo "Booted: The device is working in ${bootMode} mode. "
	else
		echo "Booted: The device is working in an unknown mode. "
	fi
	if [[ "true" == "${KSU}" ]];
	then
		if [[ "true" == "${KSU_SUKISU}" || "true" == "${BAKASU}" ]];
		then
			pauseFlag="false"
		fi
		echo "KSU (${KSU_VER_CODE}): Please "
		echo "- deploy the latest BakaSU (LKM mode) with only applications requiring root privileges configured and granted in the BakaSU Manager, "
		echo "- embed the latest SUSFS matching the kernel version via \`\`ksud insmod *.ko\`\` with the latest BRENE system module installed, "
		echo "- install the latest Zygisk Next module as a system module with Denylist Policy set to Unmount Only, "
		echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
		echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
		if [ "${androidVersion}" -ge 12 ];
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
	elif [[ "true" == "${APATCH}" ]];
	then
		echo "Apatch (${APATCH_VER_CODE}): Please "
		echo "- deploy the latest Apatch with only applications requiring root privileges configured and granted in the Apatch Manager, "
		echo "- embed the latest NoHello as a kernel module, "
		if [ "${androidVersion}" -le 12 ];
		then
			echo "- embed the latest Cherish Peekaboo as a kernel module, "
		fi
		echo "- install the latest Zygisk Next module as a system module with Denylist Policy set to Unmount Only, "
		echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
		echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
		if [ "${androidVersion}" -ge 12 ];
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
		if [[ -n "${MAGISK_VER_CODE}" ]];
		then
			pauseFlag="false"
			if [[ "${MAGISK_VER}" == *-kitsune || "${MAGISK_VER}" == *-delta ]];
			then
				echo "Magisk Delta (${MAGISK_VER_CODE}): Please "
				echo "- deploy the latest Magisk Delta with the built-in Zygisk enabled, the whitelist mode enabled, and only applications requiring root privileges configured and granted in the Magisk Delta Manager, "
				echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
				echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
				if [[ "${androidVersion}" -ge 12 ]];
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
			else
				if [[ "${MAGISK_VER}" == *-alpha ]];
				then
					echo -n "Magisk Alpha "
				elif [[ "${MAGISK_VER}" == *-beta ]];
				then
					echo -n "Magisk Beta "
				elif [[ "${MAGISK_VER}" == *-canary ]];
				then
					echo -n "Magisk Canary "
				else
					echo -n "Magisk "
				fi
				echo "(${MAGISK_VER_CODE}): Please "
				echo "- deploy the latest Magisk Alpha with the built-in Zygisk and denylist disabled, "
				echo "- launch applications requiring root privileges with root privileges granted, "
				echo "- install the latest Zygisk Next module as a system module with Denylist Policy set to Unmount Only, "
				echo "- install the latest LSPosed module as a system module with logging disabled and the narrowest scope configured for each plugin, "
				echo "- install the latest HMA-OSS module as a system module with the correct configurations, "
				if [[ ${androidVersion} -ge 12 ]];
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
			fi
			if [ "${MAGISK_VER_CODE}" -lt "${MagiskVulnerabilityVersion}" ];
			then
				echo "Magisk versions before ${MagiskVulnerabilityVersion} can contain severe privilege escalation vulnerability. You are using Magisk ${MAGISK_VER_CODE}. Please update it as soon as possible. "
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
		else
			echo "Unknown: The rooting solution used is unknown. "
		fi
	fi
else
	echo "Unbooted: The device is not working in boot mode. "
fi
if [ "$#" -lt 1 ];
then
	pauseFlag="false"
fi
echo ""

# Update (0b000X0) #
echo "# Update (0b000X0) #"
readonly currentAB="B"
readonly targetAB="A"
readonly curlTimeout=10
readonly targetAction="action${targetAB}.sh"
readonly actionDigestURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${targetAction}.sha512"
readonly webrootName="webroot"
readonly webrootDirectoryPath="${webrootName}"
readonly actionPropFileName="action.prop"
readonly actionPropFilePath="${webrootDirectoryPath}/${actionPropFileName}"
readonly actionContentURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${targetAction}"
readonly cppBinaryFileName="generate_$(getprop ro.product.cpu.abi)"
readonly cppBinaryDigestURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/generators/${cppBinaryFileName}.sha512"
readonly cppBinaryDirectoryPath="generators"
readonly cppBinaryFilePath="${cppBinaryDirectoryPath}/${cppBinaryFileName}"
readonly downloadTimeout=50
readonly progressBarWidth=40
readonly cppBinaryURL="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/generators/${cppBinaryFileName}"
readonly webrootDigestUrl="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${webrootName}.zip.sha512"
readonly webrootUrl="https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/src/${webrootName}.zip"
readonly webrootFilePath="${webrootName}.zip"

updatedAB="${currentAB}"
shellDigest="$(curl -sSfL -m ${curlTimeout} "${actionDigestURL}")"
if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -n "${shellDigest}" ];
then
	echo "Successfully fetched the SHA-512 value of the latest \`\`${targetAction}\`\` from GitHub. "
	if [[ -f "${targetAction}" && "$(sha512sum "${targetAction}" | cut -d " " -f1)" == "${shellDigest}" ]];
	then
		echo "The target action \`\`${targetAction}\`\` is already up-to-date. "
		if [[ -f "${actionPropFilePath}" && "$(cat "${actionPropFilePath}")" == "${currentAB}" ]];
		then
			echo "The action slot remained ${currentAB}. "
		else
			echo "The action slot seemed inconsistent with the actual one. "
			rm -f "${actionPropFilePath}" && echo -n "${currentAB}" > "${actionPropFilePath}" && chmod 444 "${actionPropFilePath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${actionPropFilePath}" ];
			then
				echo "Successfully synchronized the actual action slot to \"${actionPropFilePath}\". "
			else
				exitStatus=$((exitStatus | 2))
				echo "Failed to synchronize the actual action slot to \"${actionPropFilePath}\". "
			fi
		fi
	else
		echo "The target action \`\`${targetAction}\`\` is out-of-date and needs to be updated. "
		shellContent="$(curl -sSfL -m ${curlTimeout} "${actionContentURL}")"
		if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -n "${shellContent}" ];
		then
			echo "Successfully fetched the latest \`\`${targetAction}\`\` from GitHub. "
			if [[ "$(echo "${shellContent}" | sha512sum | cut -d " " -f1)" == "${shellDigest}" ]];
			then
				echo "Successfully verified the latest \`\`${targetAction}\`\`. "
				if echo "${shellContent}" | sh -n;
				then
					echo "The latest \`\`${targetAction}\`\` successfully passed the local shell syntax check (sh). "
					rm -f "${targetAction}" && echo "${shellContent}" > "${targetAction}" && chmod 744 "${targetAction}"
					if [[ $? -eq ${EXIT_SUCCESS} && -f "${targetAction}" ]];
					then
						echo "Successfully updated \`\`${targetAction}\`\`. "
						updatedAB="${targetAB}"
						rm -f "${actionPropFilePath}" && echo -n "${targetAB}" > "${actionPropFilePath}" && chmod 444 "${actionPropFilePath}"
						if [[ $? -eq ${EXIT_SUCCESS} && -f "${actionPropFilePath}" ]];
						then
							echo "Successfully swapped the action slot to ${targetAB} in \"${actionPropFilePath}\". "
						else
							exitStatus=$((exitStatus | 2))
							echo "Failed to swap the action slot to ${targetAB} in \"${actionPropFilePath}\". "
						fi
					else
						exitStatus=$((exitStatus | 2))
						echo "Failed to update \`\`${targetAction}\`\`. "
					fi
				else
					exitStatus=$((exitStatus | 2))
					echo "The latest \`\`${targetAction}\`\` failed to pass the local shell syntax check (sh). "
				fi
			else
				exitStatus=$((exitStatus | 2))
				echo "Failed to verify the latest \`\`${targetAction}\`\`. "
			fi
		else
			exitStatus=$((exitStatus | 2))
			echo "Failed to fetch the latest \`\`${targetAction}\`\` from GitHub. "
		fi
		unset shellContent
	fi
else
	exitStatus=$((exitStatus | 2))
	echo "Failed to fetch the SHA-512 value of the latest \`\`${targetAction}\`\` from GitHub. "
fi
cppBinaryDigest="$(curl -sSfL -m ${curlTimeout} "${cppBinaryDigestURL}")"
if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -n "${cppBinaryDigest}" ];
then
	echo "Successfully fetched the SHA-512 value of the latest \`\`${cppBinaryFilePath}\`\` from GitHub. "
	if [[ -f "${cppBinaryFilePath}" && "$(sha512sum "${cppBinaryFilePath}" | cut -d " " -f1)" == "${cppBinaryDigest}" ]];
	then
		echo "The generator is already up-to-date. "
	else
		echo "The current generator is out-of-date and needs to be updated. "
		abortFlag=${EXIT_SUCCESS}
		if [ -f "${cppBinaryFilePath}" ];
		then
			rm -f "${cppBinaryFilePath}.bak" && mv "${cppBinaryFilePath}" "${cppBinaryFilePath}.bak"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${cppBinaryFilePath}.bak" ];
			then
				echo "Successfully backed up \"${cppBinaryFilePath}\" by renaming it to \"${cppBinaryFilePath}.bak\". "
			else
				abortFlag=${EXIT_FAILURE}
				exitStatus=$((exitStatus | 2))
				echo "Failed to back up \"${cppBinaryFilePath}\" by renaming it to \"${cppBinaryFilePath}.bak\". "
			fi
		else
			echo "Skipped backing up the old generator \"${cppBinaryFilePath}\" due to its absence. "
			mkdir -p "${cppBinaryDirectoryPath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${cppBinaryDirectoryPath}" ];
			then
				echo "Successfully prepared the directory \"${cppBinaryDirectoryPath}\". "
			else
				abortFlag=${EXIT_FAILURE}
				exitStatus=$((exitStatus | 2))
				echo "Failed to prepare the directory \"${cppBinaryDirectoryPath}\". "
			fi
		fi
		if [ "${EXIT_SUCCESS}" -eq "${abortFlag}" ];
		then
			echo "Trying to download the latest generator within ${downloadTimeout} seconds. "
			COLUMNS=${progressBarWidth} curl -fL --progress-bar --connect-timeout ${curlTimeout} -m ${downloadTimeout} "${cppBinaryURL}" -o "${cppBinaryFilePath}"
			if [[ "$(sha512sum "${cppBinaryFilePath}" | cut -d " " -f1)" == "${cppBinaryDigest}" ]];
			then
				echo "Successfully updated and verified the generator. "
				if [[ -f "${cppBinaryFilePath}.bak" ]];
				then
					rm -f "${cppBinaryFilePath}.bak"
					if [[ $? -eq ${EXIT_SUCCESS} ]];
					then
						echo "Successfully removed \"${cppBinaryFilePath}.bak\". "
					else
						echo "Failed to remove \"${cppBinaryFilePath}.bak\". "
					fi
				else
					echo "The backup file \"${cppBinaryFilePath}.bak\" to be removed did not exist. "
				fi
			else
				exitStatus=$((exitStatus | 2))
				echo "Failed to update or verify the generator. "
				if [ -f "${cppBinaryFilePath}.bak" ];
				then
					rm -f "${cppBinaryFilePath}" && mv "${cppBinaryFilePath}.bak" "${cppBinaryFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${cppBinaryFilePath}" ];
					then
						echo "Successfully restored \"${cppBinaryFilePath}.bak\" to \"${cppBinaryFilePath}\". "
					else
						echo "Failed to restore \"${cppBinaryFilePath}.bak\" to \"${cppBinaryFilePath}\". "
					fi
				else
					echo "The backup file \"${cppBinaryFilePath}.bak\" to be restored did not exist. "
				fi
			fi
		fi
	fi
else
	exitStatus=$((exitStatus | 2))
	echo "Failed to fetch the SHA-512 value of the latest \`\`${cppBinaryFileName}\`\` from GitHub. "
fi
webrootDigest="$(curl -sSfL -m ${curlTimeout} "${webrootDigestUrl}")"
if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -n "${webrootDigest}" ];
then
	echo "Successfully fetched the SHA-512 value of the latest ZIP file of the web UI. "
	if [[ -d "${webrootDirectoryPath}" && "$(find "${webrootDirectoryPath}" -type f ! -name "*.sha512" ! -name "*.prop" -exec sha512sum {} \; | sort)" == "${webrootDigest}" ]];
	then
		echo "The current web UI is already up-to-date. "
	else
		echo "The current web UI is out-of-date and needs to be updated. "
		abortFlag=${EXIT_SUCCESS}
		if [[ -d "${webrootDirectoryPath}" ]];
		then
			rm -rf "${webrootDirectoryPath}.bak" && mv -fT "${webrootDirectoryPath}" "${webrootDirectoryPath}.bak"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${webrootDirectoryPath}.bak" ];
			then
				echo "Successfully backed up \"${webrootDirectoryPath}\" by renaming it to \"${webrootDirectoryPath}.bak\". "
			else
				abortFlag=${EXIT_FAILURE}
				exitStatus=$((exitStatus | 2))
				echo "Failed to back up \"${webrootDirectoryPath}\" by renaming it to \"${webrootDirectoryPath}.bak\". "
			fi
		else
			echo "Skipped backing up the old web UI directory \"${webrootDirectoryPath}\" due to its absence. "
		fi
		if [ "${EXIT_SUCCESS}" -eq "${abortFlag}" ];
		then
			echo "Trying to download the latest web UI within ${downloadTimeout} seconds. "
			curl -fL --progress-bar --connect-timeout ${curlTimeout} -m ${downloadTimeout} "${webrootUrl}" -o "${webrootFilePath}" && unzip "${webrootFilePath}" -d "${webrootDirectoryPath}" && rm -f "${webrootFilePath}"
			if [[ $? -eq ${EXIT_SUCCESS} && -d "${webrootDirectoryPath}" && "$(find "${webrootDirectoryPath}" -type f ! -name "*.sha512" ! -name "*.prop" -exec sha512sum {} \; | sort)" == "${webrootDigest}" ]];
			then
				echo "Successfully updated and verified the web UI. "
				if [ -d "${webrootDirectoryPath}.bak" ];
				then
					rm -f "${actionPropFilePath}" && echo -n "${updatedAB}" > "${actionPropFilePath}" && chmod 444 "${actionPropFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ];
					then
						echo "Successfully restored the action slot \"${updatedAB}\". "
						rm -rf "${webrootDirectoryPath}.bak"
						if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ ! -e "${webrootDirectoryPath}.bak" ];
						then
							echo "Successfully removed \"${webrootDirectoryPath}.bak\". "
						else
							echo "Failed to remove \"${webrootDirectoryPath}.bak\". "
						fi
					else
						echo "Failed to restore the action slot \"${updatedAB}\". "
					fi
				else
					echo "The backup directory \"${webrootDirectoryPath}.bak\" to be removed did not exist. "
				fi
			else
				exitStatus=$((exitStatus | 2))
				echo "Failed to update or verify the web UI. "
				if [ -d "${webrootDirectoryPath}.bak" ];
				then
					rm -rf "${webrootDirectoryPath}" && mv -fT "${webrootDirectoryPath}.bak" "${webrootDirectoryPath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${webrootDirectoryPath}" ];
					then
						echo "Successfully restored \"${webrootDirectoryPath}.bak\" to \"${webrootDirectoryPath}\". "
					else
						echo "Failed to restore \"${webrootDirectoryPath}.bak\" to \"${webrootDirectoryPath}\". "
					fi
				else
					echo "The backup directory \"${webrootDirectoryPath}.bak\" to be restored did not exist. "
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
readonly zygiskSolutionModuleId="zygisksu"
readonly shamikoModuleId="zygisk_shamiko"
readonly shamikoConfigurationDirectoryPath="${AdbDirectoryPath}/shamiko"
readonly shamikoWhitelistConfigurationFileName="whitelist"
readonly shamikoWhitelistConfigurationFilePath="${shamikoConfigurationDirectoryPath}/${shamikoWhitelistConfigurationFileName}"
readonly zygiskAssistantModuleId="zygisk-assistant"
readonly noHelloModuleId="zygisk_nohello"
readonly noHelloConfigurationDirectoryPath="${AdbDirectoryPath}/nohello"
readonly noHelloWhitelistConfigurationFileName="whitelist"
readonly noHelloWhitelistConfigurationFilePath="${noHelloConfigurationDirectoryPath}/${noHelloWhitelistConfigurationFileName}"
readonly zygiskNextConfigurationDirectoryPath="${AdbDirectoryPath}/zygisksu"
readonly zygiskNextDenylistPolicyConfigurationFileName="denylist_policy"
readonly zygiskNextDenylistPolicyConfigurationFilePath="${zygiskNextConfigurationDirectoryPath}/${zygiskNextDenylistPolicyConfigurationFileName}"
readonly zygiskNextDenylistEnforceConfigurationFileName="denylist_enforce"
readonly zygiskNextDenylistEnforceConfigurationFilePath="${zygiskNextConfigurationDirectoryPath}/${zygiskNextDenylistEnforceConfigurationFileName}"
readonly rezygiskConfigurationDirectoryPath="${AdbDirectoryPath}/rezygisk"
readonly neozygiskConfigurationDirectoryPath="${AdbDirectoryPath}/neozygisk"
readonly builtInZygiskFilePath="${AdbDirectoryPath}/magisk/zygisk"

function isModuleInstalled
{
	moduleInstallationDirectoryPath="${AdbDirectoryPath}/modules/$1"
	if [[ -d "${moduleInstallationDirectoryPath}" ]];
	then
		modulePropFileName="module.prop"
		modulePropFilePath="${moduleInstallationDirectoryPath}/${modulePropFileName}"
		if [[ -f "${modulePropFilePath}" ]];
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

if znctl status 2>/dev/null | grep -qF "inject_state:1";
then
	znctlStatus="1"
else
	znctlStatus="0"
fi
if [[ "${ZYGISK_ENABLED}" == "1" || "${znctlStatus}" == "1" ]];
then
	zygiskSolutionModuleName="$(isModuleInstalled "${zygiskSolutionModuleId}")"
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "The Zygisk solution was implemented by ${zygiskSolutionModuleName}. "
		toBeWritten="2"
		if isModuleInstalled "${shamikoModuleId}" > /dev/null;
		then
			toBeWritten="0"
			echo "The Shamiko module was installed. "
			if [[ "true" == "${APATCH}" ]];
			then
				echo "Please kindly acknowledge that the Shamiko module does not work with Apatch. Please consider using ReZygisk + NoHello in Apatch. "
			elif [[ ${MAGISK_VER} == *-kitsune || ${MAGISK_VER} == *-delta ]];
			then
				echo "Please kindly acknowledge that the Shamiko module does not work with Magisk Delta. Please consider switching to Magisk Alpha or removing the Shamiko module. "
			fi
			mkdir -p "${shamikoConfigurationDirectoryPath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${shamikoConfigurationDirectoryPath}" ];
			then
				echo "Successfully prepared the Shamiko configuration directory \"${shamikoConfigurationDirectoryPath}\". "
				if [ -f "${shamikoWhitelistConfigurationFilePath}" ];
				then
					echo "The Shamiko whitelist configuration file \"${shamikoWhitelistConfigurationFilePath}\" already existed. "
				else
					echo "The Shamiko whitelist configuration file \"${shamikoWhitelistConfigurationFilePath}\" did not exist. "
					touch "${shamikoWhitelistConfigurationFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${shamikoWhitelistConfigurationFilePath}" ];
					then
						echo "Successfully created the Shamiko whitelist configuration file \"${shamikoWhitelistConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to create the Shamiko whitelist configuration file \"${shamikoWhitelistConfigurationFilePath}\". "
					fi
				fi
			else
				echo "Failed to prepare the Shamiko configuration directory \"${shamikoConfigurationDirectoryPath}\". "
			fi
		else
			echo "The Shamiko module was not installed. "
		fi
		if isModuleInstalled "${zygiskAssistantModuleId}" > /dev/null;
		then
			if [[ "0" == "${toBeWritten}" ]];
			then
				if [[ "${APATCH}" != "true" && ${MAGISK_VER} != *-kitsune && ${MAGISK_VER} != *-delta ]];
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
		if isModuleInstalled "${noHelloModuleId}" > /dev/null;
		then
			if [[ "0" == "${toBeWritten}" ]];
			then
				if [[ "${APATCH}" != "true" && ${MAGISK_VER} != *-kitsune && ${MAGISK_VER} != *-delta ]];
				then
					echo "The NoHello module was installed while the Shamiko or the Zygisk Assistant module was installed, which can cause compatibility issues. Please consider only using the Shamiko module in your environment. "
				else
					echo "The NoHello module was installed while the Shamiko or the Zygisk Assistant module was installed, which can cause compatibility issues. Please consider only using the NoHello module in your environment. "
				fi
			else
				echo "The NoHello module was installed. "
			fi
			mkdir -p "${noHelloConfigurationDirectoryPath}"
			if [[ $? -eq ${EXIT_SUCCESS} && -d "${noHelloConfigurationDirectoryPath}" ]];
			then
				echo "Successfully prepared the NoHello configuration directory \"${noHelloConfigurationDirectoryPath}\". "
				if [[ -f "${noHelloWhitelistConfigurationFilePath}" ]];
				then
					echo "The NoHello whitelist configuration file \"${noHelloWhitelistConfigurationFilePath}\" already existed. "
				else
					echo "The NoHello whitelist configuration file \"${noHelloWhitelistConfigurationFilePath}\" did not exist. "
					touch "${noHelloWhitelistConfigurationFilePath}"
					if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${noHelloWhitelistConfigurationFilePath}" ];
					then
						echo "Successfully created the NoHello whitelist configuration file \"${noHelloWhitelistConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to create the NoHello whitelist configuration file \"${noHelloWhitelistConfigurationFilePath}\". "
					fi
				fi
			else
				echo "Failed to prepare the NoHello configuration directory \"${noHelloConfigurationDirectoryPath}\". "
			fi
		else
			echo "The NoHello module was not installed. "
		fi
		if [[ "Zygisk Next" == "${zygiskSolutionModuleName}" ]];
		then
			mkdir -p "${zygiskNextConfigurationDirectoryPath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${zygiskNextConfigurationDirectoryPath}" ];
			then
				echo "Successfully prepared the Zygisk Next configuration directory \"${zygiskNextConfigurationDirectoryPath}\". "
				if [[ -f "${zygiskNextDenylistPolicyConfigurationFilePath}" && "1" == "$(cat "${zygiskNextDenylistPolicyConfigurationFilePath}")" ]];
				then
					echo "The Zygisk Next denylist policy configuration file \"${zygiskNextDenylistPolicyConfigurationFilePath}\" is already configured. "
				else
					echo "The Zygisk Next denylist policy configuration file \"${zygiskNextDenylistPolicyConfigurationFilePath}\" was not configured. "
					echo -n "1" > "${zygiskNextDenylistPolicyConfigurationFilePath}"
					if [[ $? -eq ${EXIT_SUCCESS} && -f "${zygiskNextDenylistPolicyConfigurationFilePath}" ]];
					then
						echo "Successfully wrote \"1\" to the Zygisk Next denylist policy configuration file \"${zygiskNextDenylistPolicyConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to write \"1\" to the Zygisk Next denylist policy configuration file \"${zygiskNextDenylistPolicyConfigurationFilePath}\". "
					fi
				fi
				if [[ -f "${zygiskNextDenylistEnforceConfigurationFilePath}" && "${toBeWritten}" == "$(cat "${zygiskNextDenylistEnforceConfigurationFilePath}")" ]];
				then
					echo "The Zygisk Next denylist enforce configuration file \"${zygiskNextDenylistEnforceConfigurationFilePath}\" is already configured. "
				else
					echo "The Zygisk Next denylist enforce configuration file \"${zygiskNextDenylistEnforceConfigurationFilePath}\" was not configured. "
					echo -n "${toBeWritten}" > "${zygiskNextDenylistEnforceConfigurationFilePath}"
					if [[ $? -eq ${EXIT_SUCCESS} && -f "${zygiskNextDenylistEnforceConfigurationFilePath}" ]];
					then
						echo "Successfully wrote \"${toBeWritten}\" to the Zygisk Next denylist enforce configuration file \"${zygiskNextDenylistEnforceConfigurationFilePath}\". "
					else
						exitStatus=$((exitStatus | 4))
						echo "Failed to write \"${toBeWritten}\" to the Zygisk Next denylist enforce configuration file \"${zygiskNextDenylistEnforceConfigurationFilePath}\". "
					fi
				fi
			else
				echo "Failed to prepare the Zygisk Next configuration directory \"${zygiskNextConfigurationDirectoryPath}\". "
			fi
			if [ -d "${rezygiskConfigurationDirectoryPath}" ];
			then
				echo "The ReZygisk configuration directory exists while the Zygisk Next is using. Please consider removing the ReZygisk configuration directory. "
			fi
			if [ -d "${neozygiskConfigurationDirectoryPath}" ];
			then
				echo "The NeoZygisk configuration directory exists while the Zygisk Next is using. Please consider removing the NeoZygisk configuration directory. "
			fi
		elif [[ "ReZygisk" == "${zygiskSolutionModuleName}" ]];
		then
			if [ -d "${zygiskNextConfigurationDirectoryPath}" ];
			then
				echo "The Zygisk Next configuration directory exists while the ReZygisk is using. Please consider removing the Zygisk Next configuration directory. "
			fi
			if [ -d "${neozygiskConfigurationDirectoryPath}" ];
			then
				echo "The NeoZygisk configuration directory exists while the ReZygisk is using. Please consider removing the NeoZygisk configuration directory. "
			fi
		elif [[ "NeoZygisk" == "${zygiskSolutionModuleName}" ]];
		then
			if [ -d "${zygiskNextConfigurationDirectoryPath}" ];
			then
				echo "The Zygisk Next configuration directory exists while the NeoZygisk is using. Please consider removing the Zygisk Next configuration directory. "
			fi
			if [ -d "${rezygiskConfigurationDirectoryPath}" ];
			then
				echo "The ReZygisk configuration directory exists while the NeoZygisk is using. Please consider removing the ReZygisk configuration directory. "
			fi
			if isModuleInstalled "${shamikoModuleId}" > /dev/null;
			then
				if [[ "true" == "${APATCH}" ]];
				then
					echo "The Shamiko module does not work with Apatch or NeoZygisk. Please consider removing this module and switching to ReZygisk + NoHello. "
				else
					echo "The Shamiko module does not work with NeoZygisk. Please consider either switching to Zygisk Next or removing this module. "
				fi
			fi
			if isModuleInstalled "${noHelloModuleId}" > /dev/null;
			then
				echo "The NoHello module does not work with NeoZygisk. Please consider either switching to ReZygisk or removing this module. "
			fi
		fi
	elif [ -f "${builtInZygiskFilePath}" ];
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
	readonly generationOutputDirectoryPath="${EXTERNAL_STORAGE}/Download/.${moduleName}"
else
	readonly generationOutputDirectoryPath="/sdcard/Download/.${moduleName}"
fi
readonly TrickyStoreConfigurationDirectoryPath="${AdbDirectoryPath}/tricky_store"
readonly TrickyStoreTargetFileName="target.txt"
readonly TrickyStoreTargetFilePath="${TrickyStoreConfigurationDirectoryPath}/${TrickyStoreTargetFileName}"
readonly TEESimulatorConfigurationFilePath="${AdbDirectoryPath}/teesim/config.json"
readonly OhMyKeymintInjectorFilePath="${AdbDirectoryPath}/omk/omkdata/injector.toml"
readonly databaseFileName="database.json"
readonly databaseFilePath="${webrootDirectoryPath}/${databaseFileName}"
readonly hmaV92WhitelistConfigurationFileName=".hmaV92WhitelistConfiguration.json"
readonly hmaV92WhitelistConfigurationFilePath="${generationOutputDirectoryPath}/${hmaV92WhitelistConfigurationFileName}"
readonly hmaV92BlacklistConfigurationFileName=".hmaV92BlacklistConfiguration.json"
readonly hmaV92BlacklistConfigurationFilePath="${generationOutputDirectoryPath}/${hmaV92BlacklistConfigurationFileName}"
readonly hmaV93WhitelistConfigurationFileName=".hmaV93WhitelistConfiguration.json"
readonly hmaV93WhitelistConfigurationFilePath="${generationOutputDirectoryPath}/${hmaV93WhitelistConfigurationFileName}"
readonly hmaV93BlacklistConfigurationFileName=".hmaV93BlacklistConfiguration.json"
readonly hmaV93BlacklistConfigurationFilePath="${generationOutputDirectoryPath}/${hmaV93BlacklistConfigurationFileName}"
readonly hmaossV93WhitelistConfigurationFileName=".hmaossV93WhitelistConfiguration.json"
readonly hmaossV93WhitelistConfigurationFilePath="${generationOutputDirectoryPath}/${hmaossV93WhitelistConfigurationFileName}"
readonly hmaossV93BlacklistConfigurationFileName=".hmaossV93BlacklistConfiguration.json"
readonly hmaossV93BlacklistConfigurationFilePath="${generationOutputDirectoryPath}/${hmaossV93BlacklistConfigurationFileName}"
readonly pathTesterFileName=".pathTester.sh"
readonly pathTesterFilePath="${generationOutputDirectoryPath}/${pathTesterFileName}"
readonly defaultReadTimeout=5
readonly tmpDirectoryPath="/data/local/tmp"
readonly VK_UP=38
readonly VK_DOWN=40
readonly VK_POWER=13
readonly VK_SCREEN=20
readonly largerOldScanningScope="/data"
readonly smallerOldScanningScope="/data/misc"
gapTime=0

function generate
{
	set -- -i "${databaseFilePath}" -l "Info" -oa92w "${hmaV92WhitelistConfigurationFilePath}" -oa92b "${hmaV92BlacklistConfigurationFilePath}" -oa93w "${hmaV93WhitelistConfigurationFilePath}" -oa93b "${hmaV93BlacklistConfigurationFilePath}" -os93w "${hmaossV93WhitelistConfigurationFilePath}" -os93b "${hmaossV93BlacklistConfigurationFilePath}" -op "${pathTesterFilePath}"
	if [[ "true" == "${tFlag}" ]];
	then
		set -- "$@" -ot "${TrickyStoreTargetFilePath}"
	fi
	if [[ "true" == "${cFlag}" ]];
	then
		set -- "$@" -ic "${TEESimulatorConfigurationFilePath}" -oc "${TEESimulatorConfigurationFilePath}"
	fi
	if [[ "true" == "${iFlag}" ]];
	then
		set -- "$@" -ii "${OhMyKeymintInjectorFilePath}" -oi "${OhMyKeymintInjectorFilePath}"
	fi
	"${cppBinaryFilePath}" "$@"
}

function getTheKeyPressed
{
	local readTimeout namedPipeFilePath namedPipeFileName childProcessID pressString pressCode
	if echo "$1" | grep -qE '^[1-9][0-9]*$';
	then
		readTimeout=$1
	else
		readTimeout=${defaultReadTimeout}
	fi
	
	# read -r -t ${readTimeout} pressString < <(getevent -ql) #
	case "$2" in
		"${tmpDirectoryPath}/"*[!\/]*)
			namedPipeFilePath=$2
			;;
		*)
			namedPipeFileName="${moduleID}$(date +%Y%m%d%H%M%S%N).$$"
			namedPipeFilePath="${tmpDirectoryPath}/${namedPipeFileName}"
			;;
	esac
	mkfifo "${namedPipeFilePath}" 2>/dev/null || { echo "Failed to create the named pipe file \"${namedPipeFilePath}\". "; return ${EOF}; }
	getevent -ql > "${namedPipeFilePath}" &
	childProcessID=$!
	read -r -t ${readTimeout} pressString < "${namedPipeFilePath}"
	pressCode=$?
	kill ${childProcessID} 2>/dev/null
	wait ${childProcessID} 2>/dev/null
	rm -f "${namedPipeFilePath}"
	# pressCode=$? #
	
	if [ "${EXIT_SUCCESS}" -eq "${pressCode}" ];
	then
		if [[ "${pressString}" == *KEY_VOLUMEUP* ]];
		then
			echo "The [+] was pressed. "
			return ${VK_UP}
		elif [[ "${pressString}" == *KEY_VOLUMEDOWN* ]];
		then
			echo "The [-] was pressed. "
			return ${VK_DOWN}
		elif [[ "${pressString}" == *KEY_POWER* ]];
		then
			echo "The power key was pressed. "
			return ${VK_POWER}
		elif [[ "${pressString}" == *ABS_MT_TRACKING_ID* ]];
		then
			echo "The screen was pressed. "
			return ${VK_SCREEN}
		else
			echo "The following unknown event occurred. "
			echo "${pressString}" | sed 's/^/\t/'
			return ${EXIT_FAILURE}
		fi
	else
		echo "Users did not respond within ${readTimeout} second(s). "
		return ${EOF}
	fi
}

function computeTimeDelta
{
	local endTimeString endTimeInteger endTimeDecimal startTimeString startTimeInteger startTimeDecimal returnStatus lowerIntegerBorrowFlag timeDeltaDecimal endTimeIntegerLength endTimeIntegerLowerDigits endTimeIntegerHigherDigits startTimeIntegerLength startTimeIntegerLowerDigits startTimeIntegerHigherDigits higherIntegerBorrowFlag timeDeltaIntegerLowerDigits timeDeltaIntegerHigherDigits timeDeltaInteger
	endTimeString="$1"
	endTimeInteger="$(echo "${endTimeString%%.*}" | sed 's/^0*//')"
	if [ -z "${endTimeInteger}" ];
	then
		endTimeInteger=0
	fi
	endTimeDecimal="$(echo "${endTimeString}" | sed -n -E 's/^[^.]*\.([0-9]{1,9}).*/\1/p')"
	[ -z "${endTimeDecimal}" ] && endTimeDecimal=0
	startTimeString="$2"
	startTimeInteger="$(echo "${startTimeString%%.*}" | sed 's/^0*//')"
	if [ -z "${startTimeInteger}" ];
	then
		startTimeInteger=0
	fi
	startTimeDecimal="$(echo "${startTimeString}" | sed -n -E 's/^[^.]*\.([0-9]{1,9}).*/\1/p')"
	[[ -z "${startTimeDecimal}" ]] && startTimeDecimal=0
	returnStatus=0
	lowerIntegerBorrowFlag="false"
	if echo "${startTimeDecimal}" | grep -qE '^[0-9]{1,9}$' && echo "${endTimeDecimal}" | grep -qE '^[0-9]{1,9}$';
	then
		endTimeDecimal=$(printf "%-9s" "${endTimeDecimal}" | tr ' ' '0' | sed 's/^0*//')
		[ -z "${endTimeDecimal}" ] && endTimeDecimal=0
		startTimeDecimal="$(printf "%-9s" "${startTimeDecimal}" | tr ' ' '0' | sed 's/^0*//')"
		[ -z "${startTimeDecimal}" ] && startTimeDecimal=0
		if [ "${endTimeDecimal}" -ge "${startTimeDecimal}" ];
		then
			timeDeltaDecimal=$((${endTimeDecimal} - ${startTimeDecimal}))
		else
			lowerIntegerBorrowFlag="true"
			timeDeltaDecimal=$((1000000000 + ${endTimeDecimal} - ${startTimeDecimal})) # [1-9]{0,9} + 1000000000 <= 1999999999 < 2147483648 = 2 ** 31
		fi
	else
		timeDeltaDecimal=0
		returnStatus=$((returnStatus | 1))
	fi
	if echo "${startTimeInteger}" | grep -qE '^([1-9][0-9]*|0)$' && echo "${endTimeInteger}" | grep -qE '^([1-9][0-9]*|0)$';
	then
		endTimeIntegerLength=$(echo -n "${endTimeInteger}" | wc -c)
		if [ "${endTimeIntegerLength}" -ge 19 ];
		then
			returnStatus=$((returnStatus | 4))
			echo 0
			return ${returnStatus}
		elif [ "${endTimeIntegerLength}" -ge 10 ];
		then
			endTimeIntegerLowerDigits="$(echo -n "${endTimeInteger}" | sed 's/^.*\(.\{9\}\)$/\1/' | sed 's/^0*//')"
			[ -z "${endTimeIntegerLowerDigits}" ] && endTimeIntegerLowerDigits=0
			endTimeIntegerHigherDigits="$(echo -n "${endTimeInteger}" | sed 's/.\{9\}$//')"
			[ -z "${endTimeIntegerHigherDigits}" ] && endTimeIntegerHigherDigits=0
		else
			endTimeIntegerLowerDigits="${endTimeInteger}"
			endTimeIntegerHigherDigits=0
		fi
		startTimeIntegerLength=$(echo -n "${startTimeInteger}" | wc -c)
		if [ "${startTimeIntegerLength}" -ge 19 ];
		then
			returnStatus=$((returnStatus | 4))
			echo 0
			return ${returnStatus}
		elif [ "${startTimeIntegerLength}" -ge 10 ];
		then
			startTimeIntegerLowerDigits="$(echo -n "${startTimeInteger}" | sed 's/^.*\(.\{9\}\)$/\1/' | sed 's/^0*//')"
			[ -z "${startTimeIntegerLowerDigits}" ] && startTimeIntegerLowerDigits=0
			startTimeIntegerHigherDigits="$(echo -n "${startTimeInteger}" | sed 's/.\{9\}$//')"
			[ -z "${startTimeIntegerHigherDigits}" ] && startTimeIntegerHigherDigits=0
		else
			startTimeIntegerLowerDigits="${startTimeInteger}"
			startTimeIntegerHigherDigits=0
		fi
		higherIntegerBorrowFlag="false"
		if [[ "true" == "${lowerIntegerBorrowFlag}" ]];
		then
			if [ "${endTimeIntegerLowerDigits}" -ge "$((startTimeIntegerLowerDigits + 1))" ];
			then
				timeDeltaIntegerLowerDigits=$((${endTimeIntegerLowerDigits} - ${startTimeIntegerLowerDigits} - 1))
			else
				higherIntegerBorrowFlag="true"
				timeDeltaIntegerLowerDigits=$((1000000000 + ${endTimeIntegerLowerDigits} - ${startTimeIntegerLowerDigits} - 1))
			fi
		else
			if [ "${endTimeIntegerLowerDigits}" -ge "${startTimeIntegerLowerDigits}" ];
			then
				timeDeltaIntegerLowerDigits=$((${endTimeIntegerLowerDigits} - ${startTimeIntegerLowerDigits}))
			else
				higherIntegerBorrowFlag="true"
				timeDeltaIntegerLowerDigits=$((1000000000 + ${endTimeIntegerLowerDigits} - ${startTimeIntegerLowerDigits}))
			fi
		fi
		if [[ "true" == "${higherIntegerBorrowFlag}" ]];
		then
			timeDeltaIntegerHigherDigits=$((${endTimeIntegerHigherDigits} - ${startTimeIntegerHigherDigits} - 1))
		else
			timeDeltaIntegerHigherDigits=$((${endTimeIntegerHigherDigits} - ${startTimeIntegerHigherDigits}))
		fi
		if [ "${timeDeltaIntegerHigherDigits}" -lt 0 ];
		then
			returnStatus=$((returnStatus | 8))
			echo 0
			return ${returnStatus}
		fi
		timeDeltaInteger=${timeDeltaIntegerHigherDigits}$(printf "%09d" ${timeDeltaIntegerLowerDigits})
		timeDeltaInteger=$(echo "$timeDeltaInteger" | sed 's/^0*//')
		[ -z "${timeDeltaInteger}" ] && timeDeltaInteger=0
	else
		returnStatus=$((returnStatus | 2))
		echo 0
		return ${returnStatus}
	fi
	if [ "${timeDeltaDecimal}" -eq 0 ];
	then
		echo ${timeDeltaInteger}
	else
		echo ${timeDeltaInteger}.$(printf "%09d" ${timeDeltaDecimal})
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
	echo "The updating of the \`\`${cppBinaryFilePath}\`\` or the \`\`${databaseFilePath}\`\` might fail. This will use the cached database to generate the structured data formats. "
fi
if chmod 544 "${cppBinaryFilePath}";
then
	echo "Successfully made \"${cppBinaryFilePath}\" temporarily executable. "
	generate
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		if [ -f "${hmaV92WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v92 whitelist configuration JSON file \"${hmaV92WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v92 whitelist configuration JSON file \"${hmaV92WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${hmaV92BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v92 blacklist configuration JSON file \"${hmaV92BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v92 blacklist configuration JSON file \"${hmaV92BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${hmaV93WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v93 whitelist configuration JSON file \"${hmaV93WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v93 whitelist configuration JSON file \"${hmaV93WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${hmaV93BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA v93 blacklist configuration JSON file \"${hmaV93BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA v93 blacklist configuration JSON file \"${hmaV93BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${hmaossV93WhitelistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v93 whitelist configuration JSON file \"${hmaossV93WhitelistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v93 whitelist configuration JSON file \"${hmaossV93WhitelistConfigurationFilePath}\". "
		fi
		if [ -f "${hmaossV93BlacklistConfigurationFilePath}" ];
		then
			echo "Successfully generated the HMA-OSS v93 blacklist configuration JSON file \"${hmaossV93BlacklistConfigurationFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the HMA-OSS v93 blacklist configuration JSON file \"${hmaossV93BlacklistConfigurationFilePath}\". "
		fi
		if [ -f "${pathTesterFilePath}" ];
		then
			echo "Successfully generated the path tester shell script file \"${pathTesterFilePath}\". "
		else
			exitStatus=$((exitStatus | 8))
			echo "Failed to generate the path tester shell script file \"${pathTesterFilePath}\". "
		fi
		if [[ "true" == "${tFlag}" ]];
		then
			if [[ -f "${TrickyStoreTargetFilePath}" && $(stat -c %Y "${TrickyStoreTargetFilePath}") -gt ${startTime%%.*} ]];
			then
				echo "Successfully generated the Tricky Store target text file \"${TrickyStoreTargetFilePath}\"."
			else
				exitStatus=$((exitStatus | 8))
				echo "Failed to generate the Tricky Store target text file \"${TrickyStoreTargetFilePath}\"."
			fi
		fi
		if [[ "true" == "${cFlag}" ]];
		then
			if [[ -f "${TEESimulatorConfigurationFilePath}" && $(stat -c %Y "${TEESimulatorConfigurationFilePath}") -gt ${startTime%%.*} ]];
			then
				echo "Successfully updated the TEESimulator configuration JSON file \"${TEESimulatorConfigurationFilePath}\"."
			else
				exitStatus=$((exitStatus | 8))
				echo "Failed to update the TEESimulator configuration JSON file \"${TEESimulatorConfigurationFilePath}\"."
			fi
		fi
		if [[ "true" == "${iFlag}" ]];
		then
			if [[ -f "${OhMyKeymintInjectorFilePath}" && $(stat -c %Y "${OhMyKeymintInjectorFilePath}") -gt ${startTime%%.*} ]];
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
	if chmod 444 "${cppBinaryFilePath}";
	then
		echo "Successfully set the permission of \"${cppBinaryFilePath}\" to 444. "
	else
		echo "Failed to set the permission of \"${cppBinaryFilePath}\" to 444. "
	fi
else
	exitStatus=$((exitStatus | 8))
	echo "Failed to make \"${cppBinaryFilePath}\" temporarily executable. "
fi
if [ "$#" -ge 1 ];
then
	keyCode="$1"
else
	echo "Please press the [+] or [-] key in ${defaultReadTimeout} seconds if you want to perform the local scanning (\`\`/data\`\`). Otherwise, you may touch the screen to skip the timing. "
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
	for oldConfigurationDirectoryPath in $(find "${largerOldScanningScope}" -type d -a \( -name "*h_m_a_l*" -o -name "*hma*" -o -name "*hma1*" -o -name "hmal*" \))
	do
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
	done
	for oldConfigurationDirectoryPath in $(find "${smallerOldScanningScope}" -mindepth 2 -type d -a \( -name "*h_m_a_l*" -o -name "*hma*" -o -name "*hma1*" -o -name "hmal*" \))
	do
		if [ -z "$(ls -A "${oldConfigurationDirectoryPath}")" ];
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
	done
	if [ "${oldConfigurationDirectoryCount}" -ge 2 ];
	then
		echo "Found ${oldConfigurationDirectoryCount} old configuration directories of HMA and its variants in the \"${largerOldScanningScope}\" directory, with ${removedOldConfigurationDirectoryCount} removed successfully. "
	elif [ "${oldConfigurationDirectoryCount}" -eq 1 ];
	then
		echo "Found 1 old configuration directory of HMA or its variants in the \"${largerOldScanningScope}\" directory, with ${removedOldConfigurationDirectoryCount} removed successfully. "
	else
		echo "No old configuration directories of HMA or its variants were found. "
	fi
fi
echo ""

# Shell (0bX0000) #
echo "# Shell (0bX0000) #"
readonly sensitiveApplications="com.google.android.contactkeys com.google.android.safetycore com.google.android.verifier"
readonly policiesToBeDeleted="hidden_api_policy hidden_api_policy_p_apps hidden_api_policy_pre_p_apps hidden_api_blacklist_exemptions"
readonly propertiesToBeSet="ro.boot.vbmeta.device_state:locked ro.boot.verifiedbootstate:green vendor.boot.secboot:enabled"
readonly propertiesToExist="ro.boot.vbmeta.avb_version ro.boot.vbmeta.hash_alg ro.boot.vbmeta.size ro.boot.vbmeta.digest"
readonly propertiesToBeDeleted="persist.sys.vold_app_data_isolation_enabled persist.zygote.app_data_isolation"
readonly bannedSubStrings="-AICP -arter97 -blu_spark -CAF -cm- -crDroid -crdroid -CyanogenMod -Deathly -EAS- -eas- -ElementalX -Elite -franco -hadesKernel -Lineage- -lineage- -LineageOS -lineageos -mokee -MoRoKernel -Noble -Optimus -SlimRoms -Sultan -sultan"
readonly sourceXMLFilePath="/etc/compatconfig/services-platform-compat-config.xml"
readonly replacementEntry="system"
readonly targetXMLFilePath="${replacementEntry}${sourceXMLFilePath}"

echo "The sensitive applications are being handled. "
sensitiveApplicationCount=0
disabledSensitiveApplicationCount=0
packageList="$(pm list packages | sed 's/^package://')"
for sensitiveApplication in ${sensitiveApplications}
do
	if echo "${packageList}" | grep -qF "${sensitiveApplication}";
	then
		sensitiveApplicationCount=$((sensitiveApplicationCount + 1))
		if pm disable "${sensitiveApplication}" &> /dev/null;
		then
			disabledSensitiveApplicationCount=$((disabledSensitiveApplicationCount + 1))
			echo "- The sensitive application \"${sensitiveApplication}\" was detected, which has been disabled. "
		else
			exitStatus=$((exitStatus | 32))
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
for policyToBeDeleted in ${policiesToBeDeleted}
do
	policyDeletionStandardOutput="$(settings delete global "${policyToBeDeleted}" 2>&1)"
	policyDeletionExitStatus=$?
	if [ "${EXIT_SUCCESS}" -eq "${policyDeletionExitStatus}" ] && echo "${policyDeletionStandardOutput}" | grep -qE '^Deleted (0|[1-9][0-9]*) rows?$';
	then
		echo "- Successfully deleted the global policy \`\`${policyToBeDeleted}\`\` with $(echo "${policyDeletionStandardOutput}" | grep -oE '(0|[1-9][0-9]*)') row(s) deleted (${policyDeletionExitStatus}). "
	else
		exitStatus=$((exitStatus | 32))
		echo "- Failed to delete the global policy \`\`${policyToBeDeleted}\`\` (${policyDeletionExitStatus}). "
	fi
	unset policyDeletionStandardOutput
	unset policyDeletionExitStatus
done
unset policyToBeDeleted 2>/dev/null || true
echo "The properties are being handled. "
for propertyKeyValue in ${propertiesToBeSet}
do
	propertyKey="$(echo "${propertyKeyValue}" | cut -d ':' -f1)"
	propertyValue="$(echo "${propertyKeyValue}" | cut -d ':' -f2)"
	propertyGettingStandardOutput="$(getprop "${propertyKey}")"
	propertyGettingExitStatus=$?
	if [[ ${EXIT_SUCCESS} -eq ${propertyGettingExitStatus} && "${propertyGettingStandardOutput}" == "${propertyValue}" ]];
	then
		echo "- The value of \`\`${propertyKey}\`\` was \"${propertyGettingStandardOutput}\", which was proper. "
	else
		resetprop "${propertyKey}" "${propertyValue}"
		propertyResettingExitStatus=$?
		if [[ ${EXIT_SUCCESS} -eq ${propertyResettingExitStatus} && "$(getprop "${propertyKey}")" == "${propertyValue}" ]];
		then
			echo "- The value of \`\`${propertyKey}\`\` was \`\`${propertyGettingStandardOutput}\`\`, which should be and successfully be set to \`\`${propertyValue}\`\`. "
		else
			exitStatus=$((exitStatus | 32))
			echo "- The value of \`\`${propertyKey}\`\` was \`\`${propertyGettingStandardOutput}\`\`, which should be but failed to be set to \`\`${propertyValue}\`\`. "
		fi
	fi
	unset propertyKey
	unset propertyValue
	unset propertyGettingStandardOutput
	unset propertyGettingExitStatus
done
unset propertyKeyValue 2>/dev/null || true
if [ "${androidVersion}" -ge 12 ] && ! getprop "remote_provisioning.hostname" | grep -qE '^([0-9A-Za-z]([0-9A-Za-z-]{0,61}[0-9A-Za-z])?\.)+[A-Za-z]{2,}$';
then
	resetprop "remote_provisioning.hostname" "remoteprovisioning.googleapis.com"
	if [[ $? -eq ${EXIT_SUCCESS} && "$(getprop "remote_provisioning.hostname")" == "remoteprovisioning.googleapis.com" ]];
	then
		echo "- Successfully set \`\`remote_provisioning.hostname\`\` to \`\`remoteprovisioning.googleapis.com\`\`. "
	else
		exitStatus=$((exitStatus | 32))
		echo "- Failed to set \`\`remote_provisioning.hostname\`\` to \`\`remoteprovisioning.googleapis.com\`\`. "
	fi
fi
propertyToExistFlag=${EXIT_SUCCESS} # will be used to judge whether the VBMeta Fixer module should be installed
for propertyToExist in ${propertiesToExist}
do
	if [ -z "$(getprop "${propertyToExist}")" ];
	then
		propertyToExistFlag=${EXIT_FAILURE}
		exitStatus=$((exitStatus | 32))
		echo "- The property \`\`${propertyToExist}\`\` did not exist or its value was empty, which was abnormal. "
	fi
done
unset propertyToExist 2>/dev/null || true
for propertyToBeDeleted in ${propertiesToBeDeleted}
do
	resetprop -d -p "${propertyToBeDeleted}"
	if resetprop "${propertyToBeDeleted}" >/dev/null 2>&1;
	then
		exitStatus=$((exitStatus | 32))
		echo "- Failed to persistently remove the isolation property \`\`${propertyToBeDeleted}\`\`. "
	else
		echo "- Successfully persistently removed the isolation property \`\`${propertyToBeDeleted}\`\`. "
	fi
done
for propertyToBeDeleted in $(resetprop | grep -E '^\[persist\.[^]]*(entryhooks|pihook|pixelprops|spoof)' | sed -E "s/^\[([^]]+)\].*/\1/");
do
	resetprop -d -p "${propertyToBeDeleted}"
	if resetprop "${propertyToBeDeleted}" >/dev/null 2>&1;
	then
		exitStatus=$((exitStatus | 32))
		echo "- Failed to persistently remove the custom ROM property \`\`${propertyToBeDeleted}\`\`. "
	else
		echo "- Successfully persistently removed the custom ROM property \`\`${propertyToBeDeleted}\`\`. "
	fi
done
unset propertyToBeDeleted 2>/dev/null || true
if [ "${propertyToExistFlag}" -ne "${EXIT_SUCCESS}" ];
then
	if [[ "true" == "${KSU}" || "true" == "${APATCH}" ]];
	then
		echo "Missing properties, please install the latest [VBMeta Fixer](https://github.com/reveny/Android-VBMeta-Fixer) module as a system module. "
	else
		echo "Missing properties, please install the latest [VBMeta Fixer](https://github.com/reveny/Android-VBMeta-Fixer) module. "
	fi
fi
if [[ "true" == "${KSU}" ]] && command -v ksud >/dev/null 2>&1;
then
	echo "Configuring features via \`\`ksud\`\`. "
	ksud feature set adb_root 0 >/dev/null 2>&1
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "- Successfully disabled the \`\`adb_root\`\` feature. "
	else
		exitStatus=$((exitStatus | 32))
		echo "- Failed to disable the \`\`adb_root\`\` feature. "
	fi
	ksud feature set selinux_hide 1 >/dev/null 2>&1
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "- Successfully enabled the \`\`selinux_hide\`\` feature. "
	else
		exitStatus=$((exitStatus | 32))
		echo "- Failed to enable the \`\`selinux_hide\`\` feature. "
	fi
fi
bannedSubStringFoundFlag=${EXIT_SUCCESS}
kernelVersion="$(uname -r)"
for bannedSubString in ${bannedSubStrings}
do
	if [[ "${kernelVersion}" == *"${bannedSubString}"* ]];
	then
		bannedSubStringFoundFlag=${EXIT_FAILURE}
		echo "Found the banned substring \"${bannedSubString}\" in the kernel version \"${kernelVersion}\". "
		break
	fi
done
unset bannedSubString 2>/dev/null || true
if [ "${EXIT_SUCCESS}" -eq "${bannedSubStringFoundFlag}" ];
then
	echo "No banned substrings were found in the kernel version \"${kernelVersion}\". "
fi
if [[ "release-keys" == "$(getprop ro.build.tags)" ]];
then
	echo "The ROM is already signed with release keys. "
else
	echo "Please ask the ROM developers to sign the ROM with release keys. "
fi
if [[ "user" == "$(getprop ro.build.type)" ]];
then
	echo "The build type is already \`\`user\`\`. "
else
	echo "Please ask the ROM developers to build the ROM as \`\`user\`\` type. "
fi
if [ -s "${sourceXMLFilePath}" ];
then
	if grep -qF 'enableAfterTargetSdk="0" id="143937733"' "${sourceXMLFilePath}";
	then
		echo "The current \"${sourceXMLFilePath}\" is already a replaced one. "
	else
		echo "Generating replacement, the \"${sourceXMLFilePath}\" will be replaced after the device reboots. "
		targetXmlDirectoryPath="$(dirname "${targetXMLFilePath}")"
		if mkdir -p "${targetXmlDirectoryPath}";
		then
			echo "Successfully created the directory \"${targetXmlDirectoryPath}\". "
			toBeWritten=$(sed -E 's/(enableAfterTargetSdk=")[0-9]+(" id="143937733")/\10\2/g' "${sourceXMLFilePath}")
			echo -n "${toBeWritten}" > "${targetXMLFilePath}"
			if [[ $? -eq ${EXIT_SUCCESS} && -f "${targetXMLFilePath}" ]];
			then
				echo "Successfully generated \"${targetXMLFilePath}\". "
			else
				exitStatus=$((exitStatus | 32))
				echo "Failed to generate \"${targetXMLFilePath}\". "
			fi
		else
			exitStatus=$((exitStatus | 32))
			echo "Failed to create the directory \"${targetXmlDirectoryPath}\". "
		fi
	fi
else
	echo "The \"${sourceXMLFilePath}\" did not exist or was found to be empty. "
	rm -rf "${replacementEntry}" && mkdir -p "${replacementEntry}"
	if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${replacementEntry}" ];
	then
		echo "Successfully removed replacement in this module. "
	else
		echo "Failed to remove replacement in this module. "
	fi
fi
if [ "${androidVersion}" -ge 10 ];
then
	settings put global show_hidden_icon_apps_enabled 0
	if [[ $? -eq ${EXIT_SUCCESS} ]];
	then
		echo "Successfully enabled the feature of hiding desktop icons (Android ${androidVersion}). "
	else
		echo "Failed to enable the feature of hiding desktop icons (Android ${androidVersion}). "
	fi
fi
if [[ "$(getenforce)" == "Enforcing" ]];
then
	echo "SELinux is already enforcing. "
else
	setenforce enforcing
	if [[ $? -eq ${EXIT_SUCCESS} && "$(getenforce)" == "Enforcing" ]];
	then
		echo "SELinux was not enforcing, which has been set to enforcing. "
	else
		echo "SELinux was not enforcing, but failed to set it to enforcing. "
	fi
fi
echo ""

# Exit #
readonly variableFileName="variables.log"
readonly variableFilePath="${generationOutputDirectoryPath}/${variableFileName}"
readonly endTime="$(date '+%s.%N')"

timeDelta="$(computeTimeDelta "${endTime}" "${startTime}")"
timeDelta="$(computeTimeDelta "${timeDelta}" "${gapTime}")"
mkdir -p "${generationOutputDirectoryPath}"
set > "${variableFilePath}"
if [ "${EXIT_SUCCESS}" -eq "$((exitStatus & EXIT_FAILURE))" ];
then
	setPermissions && chmod 755 "${moduleDirectoryPath}"
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "Successfully set permissions. "
	else
		exitStatus=$((exitStatus | ${EXIT_FAILURE}))
		echo "Failed to set permissions. "
	fi
fi
if [[ "true" == "${pauseFlag}" ]];
then
	echo "Please press the [+] or [-] key to exit. "
	keyCode=${EXIT_SUCCESS}
	while [[ ${VK_UP} -ne ${keyCode} && ${VK_DOWN} -ne ${keyCode} ]]
	do
		keyMessage="$(getTheKeyPressed)"
		keyCode=$?
	done
fi
clearCaches
if [ "$?" -eq "${EXIT_SUCCESS}" ];
then
	echo "Successfully cleared caches. "
else
	exitStatus=$((exitStatus | ${EXIT_FAILURE}))
	echo "Failed to clear caches. "
fi
echo "Finished executing the \`\`action.sh\`\` in ${timeDelta} second(s) (${exitStatus}). "
exit ${exitStatus}

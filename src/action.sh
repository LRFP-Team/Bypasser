#!/system/bin/sh
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly EOF=255
readonly VK_POWER=13
readonly VK_SCREEN=20
readonly VK_UP=38
readonly VK_DOWN=40
readonly ModuleName="Bypasser"
readonly ModuleID="bypasser"
readonly ModuleDirectoryPath="$(dirname "$0")"
readonly WebrootName="webroot"
readonly WebrootDirectoryPath="${WebrootName}"
readonly ActionPropFileName="action.prop"
readonly ActionPropFilePath="${WebrootDirectoryPath}/${ActionPropFileName}"
readonly DefaultReadTimeout=5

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

exitStatus=${EXIT_SUCCESS}
clearCaches > /dev/null 2>&1
chmod 755 "${ModuleDirectoryPath}" 2>/dev/null && cd "${ModuleDirectoryPath}" 2>/dev/null
if [[ $? -eq ${EXIT_SUCCESS} && "$(basename -- "$(pwd)")" == "${ModuleID}" ]];
then
	setPermissions > /dev/null 2>&1
	if [[ ! -f "${ActionPropFilePath}" ]];
	then
		mkdir -p "${WebrootDirectoryPath}" && echo "A" > "${ActionPropFilePath}"
		if [[ $? -eq ${EXIT_SUCCESS} ]];
		then
			echo "The action configuration file \"${ActionPropFilePath}\" was missing and recovered successfully. "
		else
			echo "The action configuration file \"${ActionPropFilePath}\" was missing and could not be recovered. "
		fi
		setPermissions > /dev/null 2>&1
	fi
	if [[ -f "${ActionPropFilePath}" ]];
	then
		target="$(cat "${ActionPropFilePath}")";
		if [[ "A" == "${target}" || "B" == "${target}" ]];
		then
			actionPath="action${target}.sh"
			if [[ -f "${actionPath}" ]];
			then
				if [[ -x "${actionPath}" ]];
				then
					if sh -n "${actionPath}";
					then
						sh "${actionPath}" "$@"
						exitStatus=$?
					else
						echo "Failed to execute \`\`action.sh\`\` since the necessary script \`\`${actionPath}\`\` failed to pass the local shell syntax check (sh). "
						echo "Please try to flash the latest version of the ${ModuleName} rooting-layer system module. "
						exitStatus=${EXIT_FAILURE}
					fi
				else
					echo "Failed to execute \`\`action.sh\`\` since the necessary script \`\`${actionPath}\`\` was not executable. "
					echo "Please try to flash the latest version of the ${ModuleName} rooting-layer system module. "
					exitStatus=${EXIT_FAILURE}
				fi
			else
				echo "Failed to execute \`\`action.sh\`\` since the necessary script \`\`${actionPath}\`\` was missing. "
				echo "Please try to flash the latest version of the ${ModuleName} rooting-layer system module. "
				exitStatus=${EXIT_FAILURE}
			fi
		else
			echo "Failed to execute \`\`action.sh\`\` since an improper action configuration file was detected. "
			echo "Please try to flash the latest version of the ${ModuleName} rooting-layer system module. "
			exitStatus=${EXIT_FAILURE}
		fi
	else
		echo "Failed to execute \`\`action.sh\`\` since the action configuration file \"${ActionPropFilePath}\" was missing and unrecoverable. "
		echo "Please try to flash the latest version of the ${ModuleName} rooting-layer system module. "
		exitStatus=${EXIT_FAILURE}
	fi
	setPermissions > /dev/null 2>&1 && chmod 755 "${ModuleDirectoryPath}" 2>/dev/null
else
	echo "Failed to execute \`\`action.sh\`\` since the working directory \"$(pwd)\" is unexpected. "
	echo "Please try to flash the latest version of the ${ModuleName} rooting-layer system module. "
	exitStatus=${EOF}
fi
clearCaches > /dev/null 2>&1
exit ${exitStatus}

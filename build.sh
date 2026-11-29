#!/usr/bin/env bash
# Module (11--12) #
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly moduleName="Bypasser"
readonly moduleID="bypasser"
readonly moduleVersion="$(date +%Y%m%d%H)"
readonly moduleDirectoryPath="$(dirname "$0")"

function setPermissions
{
	returnStatus=${EXIT_SUCCESS}
	if [[ -n "$(find . -type d -exec chmod 755 {} \; 2>&1)" ]];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [[ -n "$(find . -type f ! -name "*.sha512" ! -name "LICENSE" ! -name "build.sh" -exec chmod 644 {} \; 2>&1)" ]];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [[ -n "$(find . -type f -name "*.sha512" -exec chmod 444 {} \; 2>&1)" ]];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	chmod 444 "LICENSE"
	if [[ $? -ne ${EXIT_SUCCESS} ]];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	chmod 744 "build.sh"
	if [[ $? -ne ${EXIT_SUCCESS} ]];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	return ${returnStatus}
}

echo "Welcome to the builder for the ${moduleName} rooting-layer system module! "
echo "The absolute path to this script is \"$(cd "$(dirname "$0")" && pwd)/$(basename "$0")\". "
chmod 755 "${moduleDirectoryPath}" && cd "${moduleDirectoryPath}"
if [[ $? == ${EXIT_SUCCESS} && "$(basename "$(pwd)")" == "${moduleName}" ]];
then
	echo "The current working directory is \"$(pwd)\". "
else
	echo "The working directory \"$(pwd)\" is unexpected. "
	exit 11
fi
setPermissions
if [[ $? -eq ${EXIT_SUCCESS} ]];
then
	echo "Successfully set permissions. "
else
	echo "Failed to set permissions. "
	exit 12
fi

# Check (13--15) #
readonly currentPattern="readonly currentAB="
readonly targetPattern="readonly targetAB="
readonly srcDirectoryPath="src"
readonly shellAFileName="actionA.sh"
readonly shellAFilePath="${srcDirectoryPath}/${shellAFileName}"
readonly shellBFileName="actionB.sh"
readonly shellBFilePath="${srcDirectoryPath}/${shellBFileName}"

if [[ -z "$(find . -name "build.sh" -exec bash -n {} \; 2>&1)" && -z "$(find . -name "*.sh" ! -name "build.sh" -exec sh -n {} \; 2>&1)" ]];
then
	echo "All the scripts successfully passed the local shell syntax check (bash/sh). "
else
	echo "Some of the scripts failed to pass the local shell syntax check (bash/sh). "
	exit 13
fi
shellABFlag=${EXIT_SUCCESS}
[[ "$(grep -F "${currentPattern}" "${shellAFilePath}" | head -n 1)" == "${currentPattern}\"A\"" ]] || shellABFlag=${EXIT_FAILURE}
[[ "$(grep -F "${targetPattern}" "${shellAFilePath}" | head -n 1)" == "${targetPattern}\"B\"" ]] || shellABFlag=${EXIT_FAILURE}
[[ "$(grep -F "${currentPattern}" "${shellBFilePath}" | head -n 1)" == "${currentPattern}\"B\"" ]] || shellABFlag=${EXIT_FAILURE}
[[ "$(grep -F "${targetPattern}" "${shellBFilePath}" | head -n 1)" == "${targetPattern}\"A\"" ]] || shellABFlag=${EXIT_FAILURE}
if [[ ${EXIT_SUCCESS} -eq ${shellABFlag} ]];
then
	echo "Successfully verified the A/B architecture in \"${shellAFilePath}\" and \"${shellBFilePath}\". "
else
	echo "Failed to verify the A/B architecture in \"${shellAFilePath}\" and \"${shellBFilePath}\". "
	exit 14
fi
hashA="$(sed "0,/${currentPattern}/{//d;}; 0,/${targetPattern}/{//d;}" "${shellAFilePath}" | sha512sum | cut -d' ' -f1)"
hashB="$(sed "0,/${currentPattern}/{//d;}; 0,/${targetPattern}/{//d;}" "${shellBFilePath}" | sha512sum | cut -d' ' -f1)"
if [[ "${hashA}" == "${hashB}" ]];
then
	echo "Successfully verified the differences between \"${shellAFilePath}\" and \"${shellBFilePath}\". "
else
	echo "Failed to verify the differences between \"${shellAFilePath}\" and \"${shellBFilePath}\". "
	exit 15
fi

# Compile (16--17) #
readonly cppBinaryDirectoryPath="${srcDirectoryPath}/generators"
readonly readTimeout=10
readonly cppSourceDirectoryPath="cpp/src"
readonly cppSourceFileName="generate.cpp"
readonly cppSourceFilePath="${cppSourceDirectoryPath}/${cppSourceFileName}"
readonly cppBinaryFileName="generate"

tripleABI=(
	"aarch64-linux-android21, arm64-v8a"
	"armv7a-linux-androideabi21, armeabi-v7a"
	"x86_64-linux-android21, x86_64"
	"i686-linux-android21, x86"
)
compilationFlag=${EXIT_SUCCESS}
for i in "${!tripleABI[@]}";
do
	entryABI="${tripleABI[$i]}"
	keyABI="${entryABI%,*}"
	valueABI="${entryABI#*, }"
	cppBinaryFilePath="${cppBinaryDirectoryPath}/${cppBinaryFileName}_${valueABI}"
	tripleABI[${i}]="${entryABI}, ${cppBinaryFilePath}"
	if [[ ! -f "${cppBinaryFilePath}" ]];
	then
		compilationFlag=${EXIT_FAILURE}
	fi
done
if [[ ${EXIT_SUCCESS} -eq ${compilationFlag} ]];
then
	if [[ -t 0 && -t 1 ]];
	then
		read -t ${readTimeout} -p "CPP executable binaries existing, would you like to compile the CPP sources again [yN]? " choice
		if [[ $? -ne ${EXIT_SUCCESS} ]];
		then
			choice="N"
			echo ""
		fi
		case "${choice^^}" in
			Y|YES|1|T|TRUE)
				choiceFlag=${EXIT_SUCCESS}
				;;
			*)
				choiceFlag=${EXIT_FAILURE}
				;;
		esac
	else
		choiceFlag=${EXIT_SUCCESS}
	fi
else
	choiceFlag=${EXIT_SUCCESS}
fi
if [[ ${EXIT_SUCCESS} -eq ${choiceFlag} ]];
then
	mkdir -p "${cppBinaryDirectoryPath}"
	if [[ $? -eq ${EXIT_SUCCESS} ]];
	then
		echo "Successfully prepared the directory \"${cppBinaryDirectoryPath}\". "
		compilationFlag=${EXIT_SUCCESS}
		for entryABI in "${tripleABI[@]}";
		do
			keyABI="$(echo "${entryABI}" | awk -F ', ' '{print $1}')"
			valueABI="$(echo "${entryABI}" | awk -F ', ' '{print $2}')"
			cppBinaryFilePath="$(echo "${entryABI}" | awk -F ', ' '{print $3}')"
			compilationOutputs="$(${keyABI}-clang++ -O3 -Wall -Wextra -Wpedantic -I "${cppSourceDirectoryPath}" "${cppSourceFilePath}" -o "${cppBinaryFilePath}" -static-libstdc++ -fPIE -pie 2>&1)"
			returnStatus=$?
			if [[ ${EXIT_SUCCESS} == ${returnStatus} && -z "${compilationOutputs}" && -f "${cppBinaryFilePath}" ]];
			then
				echo "Successfully compiled \"${cppSourceFilePath}\" to \"${cppBinaryFilePath}\". "
			else
				compilationFlag=${EXIT_FAILURE}
				if [[ -n "${compilationOutputs}" ]];
				then
					echo "Failed to compile \"${cppSourceFilePath}\" to \"${cppBinaryFilePath}\", or warnings occurred during the compilation. Details are as follows. "
					echo "${compilationOutputs}"
				else
					echo "Failed to compile \"${cppSourceFilePath}\" to \"${cppBinaryFilePath}\", or warnings occurred during the compilation. "
				fi
			fi
		done
		if [[ ${EXIT_SUCCESS} -ne ${compilationFlag} ]];
		then
			exit 16
		fi
	else
		echo "Failed to prepare the directory \"${cppBinaryDirectoryPath}\". "
		exit 17
	fi
fi

# Pack (21--27) #
readonly webrootName="webroot"
readonly webrootDirectoryPath="${srcDirectoryPath}/${webrootName}"
readonly webrootFilePath="${srcDirectoryPath}/${webrootName}.zip"
readonly propFileName="module.prop"
readonly propFilePath="${srcDirectoryPath}/${propFileName}"
readonly propContent="id=${moduleID}\n\
name=${moduleName}\n\
version=v${moduleVersion}\n\
versionCode=${moduleVersion}\n\
author=LRFP Team\n\
description=This is a developing rooting-layer system module for systematically bypassing environment detection related to LRFP for Android devices, where the abbreviation \"LRFP\" stands for Low-level, Rooting, Frameworks, and Plugins. \n\
updateJson=https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/update.json\n\
webuiIcon=webroot/icon.jpg"
readonly zipDirectoryPath="Release"
readonly zipFileName="${moduleName}_v${moduleVersion}.zip"
readonly zipFilePath="${zipDirectoryPath}/${zipFileName}"

if [[ -d "${srcDirectoryPath}" && -d "${srcDirectoryPath}/META-INF" && -d "${srcDirectoryPath}/system" ]];
then
	echo "Sources were found to be packed. "
	if [[ -d "${webrootDirectoryPath}" ]];
	then
		echo "The web UI folder was found to be packed. "
		(cd "${webrootDirectoryPath}" && find . -type f ! -name "*.sha512" ! -name "*.prop" | zip -J -r -v -@ -) > "${webrootFilePath}"
		if [[ $? -eq ${EXIT_SUCCESS} && -f "${webrootFilePath}" ]];
		then
			echo "Successfully packed the web UI folder. "
		else
			echo "Failed to pack the web UI folder. "
			exit 21
		fi
	fi
	if [[ $# -ge 1 ]];
	then
		echo -e -n "${propContent}" > "${propFilePath}"
		propFlag=$?
	else
		propFlag=${EXIT_SUCCESS}
	fi
	if [[ ${EXIT_SUCCESS} -eq ${propFlag} && -f "${propFilePath}" ]];
	then
		echo "Successfully generated the property file \"${propFilePath}\". "
		if [[ -z "$(find "${srcDirectoryPath}" -type f -name "*.sha512" -delete 2>&1)" ]]
		then
			echo "Successfully removed all the previous SHA-512 value files. "
		else
			echo "Failed to remove all the previous SHA-512 value files. "
			exit 22
		fi
		sha512SuccessCount=0
		sha512TotalCount=0
		for file in $(find "${srcDirectoryPath}" -type f);
		do
			sha512TotalCount=$(expr ${sha512TotalCount} + 1)
			if [[ "${webrootFilePath}" == "${file}" ]];
			then
				(cd ${srcDirectoryPath} && find "${webrootName}" -type f ! -name "*.sha512" ! -name "*.prop" -exec sha512sum {} \; | sort) > "${webrootFilePath}.sha512"
				sha512ExitCode=$?
				if [[ ${sha512TotalCount} -ge 1 && ${sha512TotalCount} -le 9 ]];
				then
					echo -n "[0${sha512TotalCount}*] "
				else
					echo -n "[${sha512TotalCount}*] "
				fi
			else
				echo -n "$(sha512sum "${file}" | cut -d " " -f1)" > "${file}.sha512"
				sha512ExitCode=$?
				if [[ ${sha512TotalCount} -ge 1 && ${sha512TotalCount} -le 9 ]];
				then
					echo -n "[0${sha512TotalCount} ] "
				else
					echo -n "[${sha512TotalCount} ] "
				fi
			fi
			if [[ ${EXIT_SUCCESS} -eq ${sha512ExitCode} && -f "${file}.sha512" ]];
			then
				sha512SuccessCount=$(expr ${sha512SuccessCount} + 1)
				echo "Successfully generated the SHA-512 value file of \"${file}\". "
			else
				echo "Failed to generate the SHA-512 value file of \"${file}\". "
			fi
		done
		echo "Successfully generated ${sha512SuccessCount} / ${sha512TotalCount} sha512 file(s). "
		if [[ ${sha512SuccessCount} -ne ${sha512TotalCount} ]];
		then
			exit 23
		fi
		if [[ ! -d "${zipDirectoryPath}" ]];
		then
			mkdir -p "${zipDirectoryPath}"
		fi
		if [[ -d "${zipDirectoryPath}" ]];
		then
			echo "Successfully prepared the ZIP directory \"${zipDirectoryPath}\". "
			(cd "${srcDirectoryPath}" && zip -J -r -v - * -x "${webrootName}.zip" -x "${webrootName}.zip.sha512") > "${zipFilePath}"
			if [[ $? -eq ${EXIT_SUCCESS} && -f "${zipFilePath}" ]];
			then
				echo "Successfully packed the ${moduleName} rooting-layer system module to \"${zipFilePath}\" via the ``zip`` command! "
			else
				echo "Failed to pack the ${moduleName} rooting-layer system module to \"${zipFilePath}\" via the ``zip`` command. "
				exit 24
			fi
		else
			echo "Failed to prepare the ZIP directory \"${zipDirectoryPath}\". "
			exit 25
		fi
	else
		echo "Failed to generate the property file \"${propFilePath}\". "
		exit 26
	fi
else
	echo "No sources were found to be packed. "
	exit 27
fi

# Changelog (31--33) #
readonly changelogDirectoryPath="."
readonly changelogFileName="changelog.md"
readonly changelogFilePath="${changelogDirectoryPath}/${changelogFileName}"

if [[ $# -ge 1 ]];
then
	history="$(cat "${changelogFilePath}" 2>&1)"
	if [[ $? -eq ${EXIT_SUCCESS} ]];
	then
		echo "Successfully read the changelog \"${changelogFilePath}\". "
	else
		history=""
		echo "Failed to read the changelog \"${changelogFilePath}\". "
	fi
	mkdir -p "${changelogDirectoryPath}"
	if [[ $? -eq ${EXIT_SUCCESS} && -d "${changelogDirectoryPath}" ]];
	then
		echo "Successfully prepared the changelog directory \"${changelogDirectoryPath}\". "
		echo -e "## ${moduleName}_v${moduleVersion}\n" > "${changelogFilePath}"
		if [[ $? -eq ${EXIT_SUCCESS} && -f "${changelogFilePath}" ]];
		then
			echo "Successfully created the changelog \"${changelogFilePath}\". "
			for argument in "${@}"
			do
				echo "${argument}" >> "${changelogFilePath}"
			done
			echo -e "\n---\n" >> "${changelogFilePath}"
			echo "${history}" >> "${changelogFilePath}"
			if [[ $? -eq ${EXIT_SUCCESS} && -f "${changelogFilePath}" ]];
			then
				echo "Successfully handled the changelog \"${changelogFilePath}\". "
			else
				echo "Failed to handle the changelog \"${changelogFilePath}\". "
				exit 31
			fi
		else
			echo "Failed to create the changelog \"${changelogFilePath}\". "
			exit 32
		fi
	else
		echo "Failed to prepare the changelog directory \"${changelogDirectoryPath}\". "
		exit 33
	fi
else
	echo "Finished the dry run of building the ${moduleName} rooting-layer system module. "
	exit ${EXIT_SUCCESS}
fi

# Update (34--36) #
readonly updateDirectoryPath="."
readonly updateFileName="update.json"
readonly updateFilePath="${updateDirectoryPath}/${updateFileName}"
readonly updateContent="{\n\
	\"version\":\"v${moduleVersion}\", \n\
	\"versionCode\":${moduleVersion}, \n\
	\"zipUrl\":\"https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/${zipFilePath}\", \n\
	\"changelog\":\"https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/${changelogFileName}\"\n\
}"

mkdir -p "${updateDirectoryPath}"
if [[ $? -eq ${EXIT_SUCCESS} && -d "${updateDirectoryPath}" ]];
then
	echo "Successfully prepared the update directory \"${updateDirectoryPath}\". "
	echo -e -n "$updateContent" > "${updateFilePath}"
	if [[ $? -eq ${EXIT_SUCCESS} && -f "${updateFilePath}" ]];
	then
		echo "Successfully created the update JSON file \"${updateFilePath}\". "
	else
		echo "Failed to create the update JSON file \"${updateFilePath}\". "
		exit 34
	fi
else
	echo "Failed to prepare the update directory \"${updateDirectoryPath}\". "
	exit 35
fi
setPermissions && chmod 755 "${moduleDirectoryPath}"
if [[ $? == ${EXIT_SUCCESS} ]];
then
	echo "Successfully set permissions. "
else
	echo "Failed to set permissions. "
	exit 36
fi

# Git (37) #
git add . && git commit -m "Module Update (${moduleVersion})" && git push
if [[ $? -eq ${EXIT_SUCCESS} ]];
then
	echo "Successfully pushed to GitHub. "
else
	echo "Failed to push to GitHub. "
	exit 37
fi

# Exit #
exit ${EXIT_SUCCESS}

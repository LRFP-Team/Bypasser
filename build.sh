#!/bin/sh

# Module (0q00?) #
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly EOF=255
readonly CurrentScriptFileName="build.sh"
readonly RepositoryDirectoryPermission="755"
readonly RepositoryWritableFilePermission="644"
readonly RepositoryReadonlyFilePermission="444"
readonly RepositoryExecutableFilePermission="744"
readonly ModuleName="Bypasser"

getRepositoryDirectoryPath()
{
	if [ -n "${BASH_VERSION}" ];
	then
		argument0="${BASH_SOURCE}"
	else
		argument0="$0"
	fi
	case "${argument0}" in
		-*)
			argument0="./${argument0}"
			;;
		*)
			argument0="${argument0}"
			;;
	esac
	logicalRepositoryDirectoryPath="$(CDPATH= cd "$(dirname "${argument0}")" && pwd)"
	physicalRepositoryDirectoryPath="$(CDPATH= cd "$(dirname "${argument0}")" && pwd -P)"
	if [ "${logicalRepositoryDirectoryPath}" = "${physicalRepositoryDirectoryPath}" ] && [ "$(basename "${argument0}")" = "${CurrentScriptFileName}" ];
	then
		echo "${physicalRepositoryDirectoryPath}"
		return ${EXIT_SUCCESS}
	else
		return ${EXIT_FAILURE}
	fi
}

setRepositoryPermissions()
{
	returnStatus=${EXIT_SUCCESS}
	if [ -n "$(find . -type d -exec chmod "${RepositoryDirectoryPermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f ! -name "*.sha512" ! -name "LICENSE" ! -name "build.sh" -exec chmod "${RepositoryWritableFilePermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f -name "*.sha512" -exec chmod "${RepositoryReadonlyFilePermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -f "LICENSE" ] && ! chmod "${RepositoryReadonlyFilePermission}" "LICENSE";
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if ! chmod "${RepositoryExecutableFilePermission}" "build.sh";
	then
		returnStatus=${EXIT_FAILURE}
	fi
	return ${returnStatus}
}

if ! repositoryDirectoryPath="$(getRepositoryDirectoryPath 2>/dev/null)";
then
	echo "[Fatal] This script is on an unusual path or is executed incorrectly. " >&2
	exit ${EOF}
fi
if ! { chmod "${RepositoryDirectoryPermission}" "${repositoryDirectoryPath}" && cd "${repositoryDirectoryPath}"; } >/dev/null 2>&1;
then
	echo "[Fatal] The current working directory is \"$(pwd)\", which is unexpected. " >&2
	exit ${EOF}
fi
exitStatus=${EXIT_SUCCESS}
echo "Welcome to the builder for the ${ModuleName} rooting-layer system module! "
echo "The absolute path to this script slot is \"${repositoryDirectoryPath}/${CurrentScriptFileName}\". "
echo "The current working directory is \"$(pwd)\". "
if setRepositoryPermissions;
then
	echo "Successfully set permissions. "
else
	echo "Failed to set permissions. "
	exit ${EXIT_FAILURE}
fi
forceCompileFlag="false"
pushFlag="false"
parseOptionsFlag="true"
argCount=$#
argIndex=0
while [ "${argIndex}" -lt "${argCount}" ];
do
	arg="$1"
	shift
	if [ "true" = "${parseOptionsFlag}" ];
	then
		case "${arg}" in
			--)
				parseOptionsFlag="false"
				;;
			[Cc]|/[Cc]|-[Cc]|[Cc][Oo][Mm][Pp][Ii][Ll][Ee]|/[Cc][Oo][Mm][Pp][Ii][Ll][Ee]|--[Cc][Oo][Mm][Pp][Ii][Ll][Ee])
				forceCompileFlag="true"
				;;
			[Pp]|/[Pp]|-[Pp]|[Pp][Uu][Ss][Hh]|/[Pp][Uu][Ss][Hh]|--[Pp][Uu][Ss][Hh])
				pushFlag="true"
				;;
			*)
				set -- "$@" "${arg}"
				;;
		esac
	else
		set -- "$@" "${arg}"
	fi
	argIndex=$((argIndex + 1))
done
unset parseOptionsFlag argCount argIndex arg

# Check (0q01?) #
readonly CurrentABString="readonly CurrentAB="
readonly SrcDirectoryPath="src"
readonly ShellAFileName="actionA.sh"
readonly ShellAFilePath="${SrcDirectoryPath}/${ShellAFileName}"
readonly ShellBFileName="actionB.sh"
readonly ShellBFilePath="${SrcDirectoryPath}/${ShellBFileName}"

shellCheckFlag=${EXIT_SUCCESS}
while IFS= read -r shellFilePath;
do
	[ -z "${shellFilePath}" ] && continue
	firstLine="$(head -n 1 "${shellFilePath}" 2>/dev/null)"
	case "${firstLine}" in
		*bash*)
			if command -v bash >/dev/null 2>&1;
			then
				if ! bash -n "${shellFilePath}";
				then
					shellCheckFlag=${EXIT_FAILURE}
				fi
			fi
			;;
		*)
			if ! sh -n "${shellFilePath}";
			then
				shellCheckFlag=${EXIT_FAILURE}
			fi
			;;
	esac
done <<EOF
$(find . -type f -name "*.sh")
EOF
if [ "${EXIT_SUCCESS}" -eq "${shellCheckFlag}" ];
then
	echo "All the shell scripts successfully passed the local shell syntax check (sh/bash). "
else
	echo "One or more of the shell scripts failed to pass the local shell syntax check (sh/bash). "
	exit 4 # 0q010
fi
if [ "$(grep "^${CurrentABString}\"A\"\$" "${ShellAFilePath}" | wc -l)" -eq 1 ] && [ "$(grep "^${CurrentABString}\"B\"\$" "${ShellBFilePath}" | wc -l)" -eq 1 ];
then
	echo "Successfully verified the A/B architecture in \"${ShellAFilePath}\" and \"${ShellBFilePath}\". "
else
	echo "Failed to verify the A/B architecture in \"${ShellAFilePath}\" and \"${ShellBFilePath}\". "
	exit 5 # 0q011
fi
if [ "$(sed "/${CurrentABString}\"A\"/d" "${ShellAFilePath}" | sha512sum | cut -d ' ' -f1)" = "$(sed "/${CurrentABString}\"B\"/d" "${ShellBFilePath}" | sha512sum | cut -d ' ' -f1)" ];
then
	echo "Successfully verified the differences between \"${ShellAFilePath}\" and \"${ShellBFilePath}\". "
else
	echo "Failed to verify the differences between \"${ShellAFilePath}\" and \"${ShellBFilePath}\". "
	exit 6 # 0q012
fi

# Compile (16--17) #
readonly CPPBinaryDirectoryPath="${SrcDirectoryPath}/generators"
readonly CPPBinaryFileName="generate"
readonly ArchitectureCompilerMappings="arm64-v8a:aarch64-linux-android21-clang++
armeabi-v7a:armv7a-linux-androideabi21-clang++
x86_64:x86_64-linux-android21-clang++
x86:i686-linux-android21-clang++"
readonly CPPSourceDirectoryPath="cpp/src"
readonly CPPSourceFileName="generate.cpp"
readonly CPPSourceFilePath="${CPPSourceDirectoryPath}/${CPPSourceFileName}"

binariesExistFlag=${EXIT_SUCCESS}
while IFS= read -r entryABI;
do
	[ -z "${entryABI}" ] && continue
	cppBinaryFilePath="${CPPBinaryDirectoryPath}/${CPPBinaryFileName}_${entryABI%%:*}"
	if [ ! -f "${cppBinaryFilePath}" ];
	then
		binariesExistFlag=${EXIT_FAILURE}
		break
	fi
done <<EOF
${ArchitectureCompilerMappings}
EOF
if [ "true" = "${forceCompileFlag}" ] || [ "${EXIT_SUCCESS}" -ne "${binariesExistFlag}" ];
then
	choiceFlag=${EXIT_SUCCESS}
else
	choiceFlag=${EXIT_FAILURE}
	echo "Skipped compiling CPP sources since all executable binaries already exist. "
fi
if [ "${EXIT_SUCCESS}" -eq "${choiceFlag}" ];
then
	mkdir -p "${CPPBinaryDirectoryPath}"
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "Successfully prepared the directory \"${CPPBinaryDirectoryPath}\". "
		compilationFlag=${EXIT_SUCCESS}
		while IFS= read -r entryABI;
		do
			[ -z "${entryABI}" ] && continue
			architecture="${entryABI%%:*}"
			compiler="${entryABI#*:}"
			cppBinaryFilePath="${CPPBinaryDirectoryPath}/${CPPBinaryFileName}_${architecture}"
			compilationOutputs="$("${compiler}" -O3 -Wall -Wextra -Wpedantic -I "${CPPSourceDirectoryPath}" "${CPPSourceFilePath}" -o "${cppBinaryFilePath}" -static-libstdc++ -fPIE -pie 2>&1)"
			returnStatus=$?
			if [ "${EXIT_SUCCESS}" -eq "${returnStatus}" ] && [ -z "${compilationOutputs}" ] && [ -f "${cppBinaryFilePath}" ];
			then
				echo "Successfully compiled \"${CPPSourceFilePath}\" to \"${cppBinaryFilePath}\". "
			else
				compilationFlag=${EXIT_FAILURE}
				if [ -n "${compilationOutputs}" ];
				then
					echo "Failed to compile \"${CPPSourceFilePath}\" to \"${cppBinaryFilePath}\", or warnings occurred during the compilation. Details are as follows. "
					echo "${compilationOutputs}"
				else
					echo "Failed to compile \"${CPPSourceFilePath}\" to \"${cppBinaryFilePath}\", or warnings occurred during the compilation. "
				fi
			fi
		done <<EOF
${ArchitectureCompilerMappings}
EOF
		if [ "${EXIT_SUCCESS}" -ne "${compilationFlag}" ];
		then
			exit 16
		fi
	else
		echo "Failed to prepare the directory \"${CPPBinaryDirectoryPath}\". "
		exit 17
	fi
fi

# Pack (21--27) #
readonly ModuleID="bypasser"
readonly ModuleVersion="$(date +%Y%m%d%H)"

readonly WebrootName="webroot"
readonly WebrootDirectoryPath="${SrcDirectoryPath}/${WebrootName}"
readonly WebrootFilePath="${SrcDirectoryPath}/${WebrootName}.zip"
readonly PropFileName="module.prop"
readonly PropFilePath="${SrcDirectoryPath}/${PropFileName}"
readonly ZipDirectoryPath="builds"
readonly ZipFileName="${ModuleName}_v${ModuleVersion}.zip"
readonly ZipFilePath="${ZipDirectoryPath}/${ZipFileName}"

if [ -d "${SrcDirectoryPath}" ] && [ -d "${SrcDirectoryPath}/META-INF" ] && [ -d "${SrcDirectoryPath}/system" ];
then
	echo "Sources were found to be packed. "
	if [ -d "${WebrootDirectoryPath}" ];
	then
		echo "The web UI directory was found to be packed. "
		(cd "${WebrootDirectoryPath}" && find . -type f ! -name "*.sha512" ! -name "*.prop" | zip -J -r -v -@ -) > "${WebrootFilePath}"
		if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${WebrootFilePath}" ];
		then
			echo "Successfully packed the web UI directory. "
		else
			echo "Failed to pack the web UI directory. "
			exit 21
		fi
	fi
	if [ "true" = "${pushFlag}" ];
	then
		printf 'id=%s\nname=%s\nversion=v%s\nversionCode=%s\nauthor=LRFP Team\ndescription=This is a developing rooting-layer system module for systematically bypassing environment detection related to LRFP for Android devices, where the abbreviation "LRFP" stands for Low-level, Rooting, Frameworks, and Plugins. \nupdateJson=https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/update.json\nwebuiIcon=webroot/icon.jpg' \
			"${ModuleID}" "${ModuleName}" "${ModuleVersion}" "${ModuleVersion}" > "${PropFilePath}"
		propFlag=$?
	else
		propFlag=${EXIT_SUCCESS}
	fi
	if [ "${EXIT_SUCCESS}" -eq "${propFlag}" ] && [ -f "${PropFilePath}" ];
	then
		echo "Successfully generated the property file \"${PropFilePath}\". "
		if find "${SrcDirectoryPath}" -type f -name "*.sha512" -exec rm -f {} \; && [ -z "$(find "${SrcDirectoryPath}" -type f -name "*.sha512")" ];
		then
			echo "Successfully removed all the previous SHA-512 value files. "
		else
			echo "Failed to remove all the previous SHA-512 value files. "
			exit 22
		fi
		sha512SuccessCount=0
		sha512TotalCount=0
		while IFS= read -r file;
		do
			[ -z "${file}" ] && continue
			sha512TotalCount=$((sha512TotalCount + 1))
			if [ "${WebrootFilePath}" = "${file}" ];
			then
				(cd "${SrcDirectoryPath}" && find "${WebrootName}" -type f ! -name "*.sha512" ! -name "*.prop" -exec sha512sum {} \; | sort) > "${WebrootFilePath}.sha512"
				sha512ExitCode=$?
				if [ "${sha512TotalCount}" -ge 1 ] && [ "${sha512TotalCount}" -le 9 ];
				then
					printf '[0%d*] ' "${sha512TotalCount}"
				else
					printf '[%d*] ' "${sha512TotalCount}"
				fi
			else
				printf '%s' "$(sha512sum "${file}" | cut -d " " -f1)" > "${file}.sha512"
				sha512ExitCode=$?
				if [ "${sha512TotalCount}" -ge 1 ] && [ "${sha512TotalCount}" -le 9 ];
				then
					printf '[0%d ] ' "${sha512TotalCount}"
				else
					printf '[%d ] ' "${sha512TotalCount}"
				fi
			fi
			if [ "${EXIT_SUCCESS}" -eq "${sha512ExitCode}" ] && [ -f "${file}.sha512" ];
			then
				sha512SuccessCount=$((sha512SuccessCount + 1))
				echo "Successfully generated the SHA-512 value file of \"${file}\". "
			else
				echo "Failed to generate the SHA-512 value file of \"${file}\". "
			fi
		done <<EOF
$(find "${SrcDirectoryPath}" -type f | sort)
EOF
		echo "Successfully generated ${sha512SuccessCount} / ${sha512TotalCount} sha512 file(s). "
		if [ "${sha512SuccessCount}" -ne "${sha512TotalCount}" ];
		then
			exit 23
		fi
		if [ ! -d "${ZipDirectoryPath}" ];
		then
			mkdir -p "${ZipDirectoryPath}"
		fi
		if [ -d "${ZipDirectoryPath}" ];
		then
			echo "Successfully prepared the ZIP directory \"${ZipDirectoryPath}\". "
			(cd "${SrcDirectoryPath}" && zip -J -r -v - * -x "${WebrootName}.zip" -x "${WebrootName}.zip.sha512") > "${ZipFilePath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ZipFilePath}" ];
			then
				echo "Successfully packed the ${ModuleName} rooting-layer system module to \"${ZipFilePath}\" via the \`\`zip\`\` command! "
			else
				echo "Failed to pack the ${ModuleName} rooting-layer system module to \"${ZipFilePath}\" via the \`\`zip\`\` command. "
				exit 24
			fi
		else
			echo "Failed to prepare the ZIP directory \"${ZipDirectoryPath}\". "
			exit 25
		fi
	else
		echo "Failed to generate the property file \"${PropFilePath}\". "
		exit 26
	fi
else
	echo "No sources were found to be packed. "
	exit 27
fi
if [ "true" != "${pushFlag}" ];
then
	echo "Finished the dry run of building the ${ModuleName} rooting-layer system module. "
	exit ${EXIT_SUCCESS}
fi

# Changelog (31--33) #
readonly ChangelogDirectoryPath="."
readonly ChangelogFileName="changelog.md"
readonly ChangelogFilePath="${ChangelogDirectoryPath}/${ChangelogFileName}"

if [ "$#" -ge 1 ];
then
	history="$(cat "${ChangelogFilePath}" 2>&1)"
	if [ "$?" -eq "${EXIT_SUCCESS}" ];
	then
		echo "Successfully read the changelog \"${ChangelogFilePath}\". "
	else
		history=""
		echo "Failed to read the changelog \"${ChangelogFilePath}\". "
	fi
	mkdir -p "${ChangelogDirectoryPath}"
	if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${ChangelogDirectoryPath}" ];
	then
		echo "Successfully prepared the changelog directory \"${ChangelogDirectoryPath}\". "
		printf '## %s_v%s\n\n' "${ModuleName}" "${ModuleVersion}" > "${ChangelogFilePath}"
		if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ChangelogFilePath}" ];
		then
			echo "Successfully created the changelog \"${ChangelogFilePath}\". "
			for argument in "$@"
			do
				printf '%s\n' "${argument}" >> "${ChangelogFilePath}"
			done
			printf '\n---\n\n%s\n' "${history}" >> "${ChangelogFilePath}"
			if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${ChangelogFilePath}" ];
			then
				echo "Successfully handled the changelog \"${ChangelogFilePath}\". "
			else
				echo "Failed to handle the changelog \"${ChangelogFilePath}\". "
				exit 31
			fi
		else
			echo "Failed to create the changelog \"${ChangelogFilePath}\". "
			exit 32
		fi
	else
		echo "Failed to prepare the changelog directory \"${ChangelogDirectoryPath}\". "
		exit 33
	fi
else
	echo "Skipped updating the changelog since no changelog entries were provided. "
fi

# Update (34--36) #
readonly UpdateDirectoryPath="."
readonly UpdateFileName="update.json"
readonly UpdateFilePath="${UpdateDirectoryPath}/${UpdateFileName}"

mkdir -p "${UpdateDirectoryPath}"
if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -d "${UpdateDirectoryPath}" ];
then
	echo "Successfully prepared the update directory \"${UpdateDirectoryPath}\". "
	printf '{\n\t"version":"v%s", \n\t"versionCode":%s, \n\t"zipUrl":"https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/%s", \n\t"changelog":"https://raw.githubusercontent.com/LRFP-Team/Bypasser/main/%s"\n}' \
		"${ModuleVersion}" "${ModuleVersion}" "${ZipFilePath}" "${ChangelogFileName}" > "${UpdateFilePath}"
	if [ "$?" -eq "${EXIT_SUCCESS}" ] && [ -f "${UpdateFilePath}" ];
	then
		echo "Successfully created the update JSON file \"${UpdateFilePath}\". "
	else
		echo "Failed to create the update JSON file \"${UpdateFilePath}\". "
		exit 34
	fi
else
	echo "Failed to prepare the update directory \"${UpdateDirectoryPath}\". "
	exit 35
fi
setRepositoryPermissions
if [ "$?" -eq "${EXIT_SUCCESS}" ];
then
	echo "Successfully set permissions. "
else
	echo "Failed to set permissions. "
	exit 36
fi

# Git (37) #
git add . && git commit -m "Module Update (${ModuleVersion})" && git push
if [ "$?" -eq "${EXIT_SUCCESS}" ];
then
	echo "Successfully pushed to GitHub. "
else
	echo "Failed to push to GitHub. "
	exit 37
fi

# Exit #
exit ${EXIT_SUCCESS}

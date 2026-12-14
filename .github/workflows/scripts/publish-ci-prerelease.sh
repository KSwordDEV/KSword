#!/usr/bin/env bash
set -euo pipefail

: "${GH_TOKEN:?GH_TOKEN is required}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
: "${GITHUB_SHA:?GITHUB_SHA is required}"
: "${GITHUB_RUN_ID:?GITHUB_RUN_ID is required}"
: "${GITHUB_REF_NAME:?GITHUB_REF_NAME is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"

readonly automatic_tag_prefix='ci-build-'
readonly retained_release_count=3
readonly driver_wait_timeout_seconds=3000
readonly warning_text='使用未经完全测试的版本可能导致：程序崩溃，系统死锁，系统崩溃，文件丢失，硬件损坏等严重后果。'

readonly -a expected_artifacts=(
  'KswordUserMode-unsigned-Release'
  'KswordSetup-unsigned-Release'
  'KswordARKLight-unsigned-Release'
  'KswordCheatEnginePlugin-x64-Release'
  'KswordCheatEngineLauncher-Release'
  'KswordARKDriver-unsigned-Release'
)

readonly download_attempt_limit=4
readonly api_read_attempt_limit=4

# BEGIN GitHub API read retry: offline regression tests execute this function.
# Buffer each response so a failed paginated request cannot leak partial data
# into a later successful attempt. Retry only idempotent reads, never releases.
gh_api_read_with_retry() {
  local description="$1"
  shift
  local attempt=1 status=1 output_file error_file

  output_file="$(mktemp)" || {
    echo "Unable to create a temporary response file for $description." >&2
    return 1
  }
  error_file="$(mktemp)" || {
    rm -f "$output_file"
    echo "Unable to create a temporary error file for $description." >&2
    return 1
  }

  while (( attempt <= api_read_attempt_limit )); do
    if gh api --method GET "$@" > "$output_file" 2> "$error_file"; then
      if ! cat "$output_file"; then
        rm -f "$output_file" "$error_file"
        return 1
      fi
      rm -f "$output_file" "$error_file"
      return 0
    else
      status=$?
    fi

    echo "Attempt $attempt/$api_read_attempt_limit failed for $description (exit $status):" >&2
    cat "$error_file" >&2
    if (( attempt < api_read_attempt_limit )); then
      sleep $(( 5 << (attempt - 1) ))
    fi
    (( attempt += 1 ))
  done

  rm -f "$output_file" "$error_file"
  echo "Unable to query $description after $api_read_attempt_limit attempts." >&2
  return "$status"
}
# END GitHub API read retry.

# BEGIN artifact source verdict: offline regression executes this function.
artifact_run_completed_successfully() {
  local result
  result="$(gh_api_read_with_retry "artifact source run $1" \
    -H 'Accept: application/vnd.github+json' \
    "/repos/$GITHUB_REPOSITORY/actions/runs/$1" \
    --jq '[.status, (.conclusion // "none")] | @tsv')" || return 1
  [[ "$result" == $'completed\tsuccess' ]]
}
# END artifact source verdict.

# Download one binary body through gh api, with context on failure.
#
# Why this exists rather than `gh api ... > file` inline:
#
#   * `gh api` is a JSON client.  When the request fails it tries to parse the
#     error body and prints `unexpected end of JSON input` - a message that
#     names neither the artifact nor the endpoint.  Under `set -e` the script
#     then aborted on that one line with nothing else in the log, which is
#     exactly what happened on 2026-09-20 (run 35530777917): the whole failure
#     report was six words that pointed at jq, and which of the seven downloads
#     died could not be recovered afterwards.
#   * These bodies come from blob storage over a 302, tens of megabytes each.
#     A transient failure there is ordinary and must not fail a release that is
#     otherwise complete.
#   * `[[ -s "$file" ]]` only rejects an *empty* file.  A JSON or HTML error
#     body is not empty, so it passed that check and blew up later inside
#     `python3 -m zipfile` or 7z with an error about the archive being corrupt
#     - pointing at the archive rather than at the failed download.  Checking
#     the magic bytes is what separates "server sent us an error page" from
#     "we really have an archive".
#
# Arguments: description, endpoint, accept header, destination, magic hex.
download_binary_body() {
  local description="$1"
  local endpoint="$2"
  local accept="$3"
  local destination="$4"
  local expected_magic="$5"
  local attempt=1
  local error_text=''
  local actual_magic=''

  while (( attempt <= download_attempt_limit )); do
    error_text="$({ gh api -H "Accept: $accept" "$endpoint" > "$destination"; } 2>&1)" && {
      if [[ ! -s "$destination" ]]; then
        error_text='the response body was empty'
      else
        actual_magic="$(head -c "$(( ${#expected_magic} / 2 ))" "$destination" | od -An -tx1 | tr -d ' \n')"
        if [[ "$actual_magic" == "$expected_magic" ]]; then
          return 0
        fi
        # Report what we actually received.  A short body is almost always the
        # API's own error JSON, and printing it turns an unexplainable failure
        # into a readable one.
        error_text="expected magic $expected_magic but got $actual_magic; first bytes: $(head -c 200 "$destination" | tr -d '\0')"
      fi
    }
    echo "Attempt $attempt/$download_attempt_limit failed for $description ($endpoint): $error_text" >&2
    rm -f "$destination"
    (( attempt++ ))
    if (( attempt <= download_attempt_limit )); then
      sleep $(( attempt * 5 ))
    fi
  done

  echo "Unable to download $description after $download_attempt_limit attempts: $endpoint" >&2
  return 1
}

# Wait for the independently triggered driver workflow for this exact push.
# Wait for the R0 outcome before choosing a complete or diagnostic release.
driver_run_id=''
driver_deadline=$((SECONDS + driver_wait_timeout_seconds))
while (( SECONDS < driver_deadline )); do
  driver_run="$(
    gh_api_read_with_retry "Driver CI for $GITHUB_SHA" \
      -H 'Accept: application/vnd.github+json' \
      "/repos/$GITHUB_REPOSITORY/actions/workflows/driver-ci.yml/runs" \
      -f branch="$GITHUB_REF_NAME" \
      -f event=push \
      -f per_page=100 \
      --jq "[.workflow_runs[] | select(.head_sha == \"$GITHUB_SHA\")][0] // {} | [(.id // 0), (.status // \"missing\"), (.conclusion // \"none\")] | @tsv"
  )" || {
    exit 1
  }

  IFS=$'\t' read -r driver_run_id driver_status driver_conclusion <<< "$driver_run"
  echo "Driver CI for $GITHUB_SHA: id=$driver_run_id status=$driver_status conclusion=$driver_conclusion"

  if [[ "$driver_status" == 'completed' ]]; then
    break
  fi

  sleep 15
done

if [[ -z "$driver_run_id" || "$driver_run_id" == '0' || "$driver_status" != 'completed' ]]; then
  echo "Timed out waiting for Driver CI to complete for $GITHUB_SHA." >&2
  exit 1
fi

ci_failed="$(python3 -c 'import json, os; print(any(job.get("result") not in ("success", "skipped") for job in json.loads(os.environ["CI_JOB_RESULTS"]).values()))')"
if [[ "$ci_failed" == 'True' || "$driver_conclusion" != 'success' ]]; then
  python3 tools/ci_failure_release.py --driver-run-id "$driver_run_id"
  # The workflow must fail even when the only failing build is in Driver CI.
  # Mark a successfully published diagnostic separately from a publish error.
  : > "$RUNNER_TEMP/ksword-ci-build-failure"
  exit 0
fi

artifact_download_root="$RUNNER_TEMP/ksword-ci-artifacts"
release_stage_root="$RUNNER_TEMP/ksword-ci-release-stage"
release_output_root="$RUNNER_TEMP/ksword-ci-release-output"
release_notes="$RUNNER_TEMP/ksword-ci-release-notes.md"
short_sha="${GITHUB_SHA:0:8}"
mkdir -p "$artifact_download_root" "$release_stage_root" "$release_output_root"

declare -A artifact_directories=()
declare -A artifact_run_ids=()
declare -A artifact_source_shas=()
declare -A artifact_created_times=()
declare -a module_archives=()

# Range-based CI may skip unchanged projects. For each named component, select
# the current run's artifact when that project was affected. Only unchanged,
# skipped projects may reuse a non-expired artifact whose source commit is the
# release commit itself or one of its ancestors.
for artifact_name in "${expected_artifacts[@]}"; do
  preferred_run_id="$GITHUB_RUN_ID"
  require_preferred_artifact='false'
  case "$artifact_name" in
    'KswordUserMode-unsigned-Release')
      require_preferred_artifact="${CURRENT_USERMODE_REQUIRED:-false}"
      ;;
    'KswordSetup-unsigned-Release')
      require_preferred_artifact="${CURRENT_SETUP_REQUIRED:-false}"
      ;;
    'KswordARKLight-unsigned-Release')
      require_preferred_artifact="${CURRENT_ARKLIGHT_REQUIRED:-false}"
      ;;
    'KswordCheatEnginePlugin-x64-Release')
      require_preferred_artifact="${CURRENT_CE_PLUGIN_REQUIRED:-false}"
      ;;
    'KswordCheatEngineLauncher-Release')
      require_preferred_artifact="${CURRENT_CE_LAUNCHER_REQUIRED:-false}"
      ;;
    'KswordARKDriver-unsigned-Release')
      preferred_run_id="$driver_run_id"
      ;;
  esac

  artifact_record="$(
    gh_api_read_with_retry "run $preferred_run_id for artifact $artifact_name" \
      -H 'Accept: application/vnd.github+json' \
      "/repos/$GITHUB_REPOSITORY/actions/runs/$preferred_run_id/artifacts" \
      -f per_page=100 \
      --jq "[.artifacts[] | select(.expired == false and .name == \"$artifact_name\")][0] // {} | [(.id // 0), (.workflow_run.id // 0), (.workflow_run.head_sha // \"missing\"), (.created_at // \"missing\")] | @tsv"
  )" || {
    exit 1
  }

  IFS=$'\t' read -r artifact_id artifact_run_id artifact_sha artifact_created_at <<< "$artifact_record"
  if [[ -z "$artifact_id" || "$artifact_id" == '0' ]]; then
    if [[ "$require_preferred_artifact" == 'true' ]]; then
      echo "Current affected project did not upload its required artifact: $artifact_name" >&2
      exit 1
    fi

    artifact_candidates="$(
      gh_api_read_with_retry "artifact $artifact_name" \
        -H 'Accept: application/vnd.github+json' \
        "/repos/$GITHUB_REPOSITORY/actions/artifacts" \
        -f name="$artifact_name" \
        -f per_page=100 \
        --jq ".artifacts[] | select(.expired == false and .workflow_run.head_branch == \"$GITHUB_REF_NAME\") | [.id, .workflow_run.id, .workflow_run.head_sha, .created_at] | @tsv"
    )" || {
      exit 1
    }

    artifact_id=0
    while IFS=$'\t' read -r candidate_id candidate_run_id candidate_sha candidate_created_at; do
      [[ -n "$candidate_id" && -n "$candidate_sha" ]] || continue
      comparison_status="$(
        gh_api_read_with_retry "artifact commit $candidate_sha against $GITHUB_SHA" \
          -H 'Accept: application/vnd.github+json' \
          "/repos/$GITHUB_REPOSITORY/compare/$candidate_sha...$GITHUB_SHA" \
          --jq '.status'
      )" || {
        exit 1
      }

      if [[ "$comparison_status" == 'identical' || "$comparison_status" == 'ahead' ]]; then
        # Failed CI still uploads normal artifact names. Reuse only artifacts
        # from a completed successful source run in a successful aggregate.
        if ! artifact_run_completed_successfully "$candidate_run_id"; then
          echo "Ignoring $artifact_name from unverified source run $candidate_run_id."
          continue
        fi
        artifact_id="$candidate_id"
        artifact_run_id="$candidate_run_id"
        artifact_sha="$candidate_sha"
        artifact_created_at="$candidate_created_at"
        break
      fi
      echo "Ignoring $artifact_name from non-ancestor commit $candidate_sha ($comparison_status)."
    done <<< "$artifact_candidates"
  fi
  if [[ -z "$artifact_id" || "$artifact_id" == '0' ]]; then
    echo "Required automatic release artifact is unavailable: $artifact_name" >&2
    exit 1
  fi

  artifact_archive="$artifact_download_root/$artifact_name.zip"
  download_binary_body \
    "artifact $artifact_name (id $artifact_id)" \
    "/repos/$GITHUB_REPOSITORY/actions/artifacts/$artifact_id/zip" \
    'application/vnd.github+json' \
    "$artifact_archive" \
    '504b0304' || exit 1

  artifact_directory="$artifact_download_root/$artifact_name"
  mkdir -p "$artifact_directory"
  python3 -m zipfile -e "$artifact_archive" "$artifact_directory"
  artifact_directories["$artifact_name"]="$artifact_directory"
  artifact_run_ids["$artifact_name"]="$artifact_run_id"
  artifact_source_shas["$artifact_name"]="$artifact_sha"
  artifact_created_times["$artifact_name"]="$artifact_created_at"
  module_archives+=("$artifact_archive")
done

# BEGIN manual template selector: the offline regression executes these functions.
# A release can contain partial archives as well as the full application.
manual_release_template_records() {
  LC_ALL=C sort -t $'\t' -k1,1r -k3,3nr | awk -F '\t' '
    NF == 4 && $3 ~ /^[0-9]+$/ && tolower($4) ~ /\.7z$/ &&
      tolower($4) !~ /(^|[-_. ])(exe([_-]?only)?|pdb|symbols?)\.7z$/ {
      print
    }
  '
}

# Reviewed complete release used by successful CI runs. Pin the exact asset and
# checksum; a replaced or missing asset must not produce an incomplete release.
readonly stable_template_record=$'2026-11-24T03:10:53Z\t5.2.1.0\t785492802\tKswordARK-5.2.1.0.7z'
readonly stable_template_digest='1cf607d3ea70511583fe2e204d8685d2022151b190a4a486cf0389f6e382c0e9'

stage_manual_release_template() {
  local record="$1" trial archive
  local published_at tag asset_id asset_name
  IFS=$'\t' read -r published_at tag asset_id asset_name <<< "$record"
  trial="$(mktemp -d "$RUNNER_TEMP/ksword-manual-template.XXXXXXXX")" || return 1
  archive="$trial/template.7z"

  if ! download_binary_body "manual release template $asset_name (asset $asset_id, tag $tag)" \
    "/repos/$GITHUB_REPOSITORY/releases/assets/$asset_id" \
    'application/octet-stream' "$archive" '377abcaf271c'; then
    echo "Skipping unavailable manual template: $asset_name" >&2
  elif [[ "$asset_id" == 785492802 ]] &&
    ! printf '%s  %s\n' "$stable_template_digest" "$archive" | sha256sum --check --status; then
    echo "Skipping pinned template with unexpected SHA-256: $asset_name" >&2
  elif ! "$seven_zip" x -y "-o$trial/extracted" "$archive"; then
    echo "Skipping unreadable manual template: $asset_name" >&2
  elif [[ ! -d "$trial/extracted/Release" || -L "$trial/extracted/Release" ]]; then
    echo "Skipping template without a real Release/ root: $asset_name" >&2
  elif [[ -n "$(find "$trial/extracted/Release" -type l -print -quit)" ]]; then
    echo "Skipping manual template containing a symbolic link: $asset_name" >&2
  elif [[ ! -s "$trial/extracted/Release/profiles/ark_dyndata_pack_v4.json.qz" ||
          ! -s "$trial/extracted/Release/profiles/launcher_support_manifest.json" ]]; then
    echo "Skipping manual template without the required release profiles: $asset_name" >&2
  elif [[ ! -e "$release_stage_root/Release" && ! -L "$release_stage_root/Release" ]] &&
    mv "$trial/extracted/Release" "$release_stage_root/Release"; then
    rm -rf -- "$trial"
    return 0
  fi

  rm -rf -- "$trial"
  return 1
}

choose_manual_release_template() {
  local records="$1" record
  while IFS= read -r record; do
    [[ -n "$record" ]] || continue
    if stage_manual_release_template "$record" >&2; then
      printf '%s\n' "$record"
      return 0
    fi
  done <<< "$records"
  echo 'No eligible manual release passed validation; trying the pinned stable template.' >&2
  if stage_manual_release_template "$stable_template_record" >&2; then
    printf '%s\n' "$stable_template_record"
    return 0
  fi
  echo 'No valid full manual release or pinned template is available; refusing to publish an incomplete package.' >&2
  return 1
}
# END manual template selector.

# Overlay fresh CI modules only after a reviewed layout was staged.
manual_release_candidates="$(
  gh_api_read_with_retry 'manual release template' --paginate \
    -H 'Accept: application/vnd.github+json' \
    "/repos/$GITHUB_REPOSITORY/releases?per_page=100" \
    --jq '.[] | select(.draft == false and ((.tag_name | startswith("ci-build-")) | not) and (((.name // "") | startswith("[CI Build] ")) | not)) as $release | $release.assets[] | select(.name | ascii_downcase | endswith(".7z")) | [$release.published_at, $release.tag_name, .id, .name] | @tsv'
)" || {
  echo 'Unable to enumerate manual releases; trying only the pinned stable template.' >&2
  manual_release_candidates=''
}

seven_zip="$(command -v 7z || command -v 7zz || true)"
if [[ -z "$seven_zip" ]]; then
  sudo apt-get update
  sudo apt-get install -y p7zip-full || sudo apt-get install -y 7zip
  seven_zip="$(command -v 7z || command -v 7zz || true)"
fi
if [[ -z "$seven_zip" ]]; then
  echo '7-Zip is unavailable on the runner.' >&2
  exit 1
fi

manual_release_records="$(printf '%s\n' "$manual_release_candidates" | manual_release_template_records)"
manual_release_record="$(choose_manual_release_template "$manual_release_records")" || exit 1
IFS=$'\t' read -r manual_published_at manual_tag manual_asset_id manual_asset_name <<< "$manual_release_record"
release_root="$release_stage_root/Release"
if [[ -n "$(find "$artifact_download_root" -type l -print -quit)" ]]; then
  echo 'A downloaded module artifact contains a symbolic link and cannot be overlaid safely.' >&2
  exit 1
fi

usermode_main="$(find "${artifact_directories[KswordUserMode-unsigned-Release]}" -type f -name 'Ksword5.1.exe' -print -quit)"
if [[ -z "$usermode_main" ]]; then
  echo 'User-mode artifact does not contain Ksword5.1.exe.' >&2
  exit 1
fi
usermode_root="$(dirname "$usermode_main")"
# The manual template may contain an older QADS. Require the selected module
# to supply this commit's DLL before overlaying anything from the template.
qads_provenance="$(python3 tools/verify_qads_runtime.py "$usermode_root")"
cp -a "$usermode_root/." "$release_root/"
python3 tools/verify_qads_runtime.py "$release_root"

arklight_exe="$(find "${artifact_directories[KswordARKLight-unsigned-Release]}" -type f -name 'KswordARKLight.exe' -print -quit)"
if [[ -z "$arklight_exe" ]]; then
  echo 'ARKLight artifact does not contain KswordARKLight.exe.' >&2
  exit 1
fi
cp -f "$arklight_exe" "$release_root/KswordARKLight.exe"

# BEGIN unified driver package: the offline regression executes this block.
# 只使用同一次驱动构建的完整安装材料；旧模板不能替代缺失的 INF/CAT。
declare -a driver_release_roots=()
while IFS= read -r -d '' driver_root_sys; do
  driver_release_root="$(dirname "$driver_root_sys")"
  if [[ -f "$driver_release_root/KswordARKDriver.inf" ]]; then
    driver_release_roots+=("$driver_release_root")
  fi
done < <(find "${artifact_directories[KswordARKDriver-unsigned-Release]}" -type f -name 'KswordARK.sys' -print0)
if (( ${#driver_release_roots[@]} != 1 )); then
  echo "Driver artifact must contain exactly one KswordARK.sys/KswordARKDriver.inf pair; found ${#driver_release_roots[@]}." >&2
  exit 1
fi
driver_release_root="${driver_release_roots[0]}"
readonly -a driver_package_files=(
  'KswordARK.sys'
  'KswordARKDriver.inf'
  'KswordARKStorageController.inf'
  'KswordARKStorageController.cat'
)
for driver_file in "${driver_package_files[@]}"; do
  if [[ ! -s "$driver_release_root/$driver_file" ]]; then
    echo "Driver artifact is missing $driver_file." >&2
    exit 1
  fi
done
mkdir -p "$release_root/KswordARKDriver"
for driver_file in "${driver_package_files[@]}"; do
  # 两种发行布局同时覆盖，防止子目录留下与新版 SYS 不匹配的旧安装包。
  cp -f "$driver_release_root/$driver_file" "$release_root/$driver_file"
  cp -f "$driver_release_root/$driver_file" "$release_root/KswordARKDriver/$driver_file"
done
# END unified driver package.

# Module ZIPs retain PDBs for debugging, while the manual-style aggregate is a
# runtime package. Remove symbols only from the validated temporary Release/.
while IFS= read -r -d '' symbol_file; do
  rm -f "$symbol_file"
done < <(find "$release_root" -type f -iname '*.pdb' -print0)

# 普通驱动目录沿用模板的签名目录文件会与新版 SYS 不匹配，必须清除。
# 可选控制器 CAT 已由上面的同次构建覆盖，保留它供交互式 PnP 安装使用。
rm -f \
  "$release_root/KswordARKDriver/kswordarkdriver.cat" \
  "$release_root/KswordARKDriver/KswordARKDriver.cat"

# Current runtime accepts the v4 profile pack only. Keep the reviewed v4 pack
# and related assets from the manual template, but do not carry legacy packs.
for legacy_version in 1 2 3; do
  rm -f \
    "$release_root/profiles/ark_dyndata_pack_v${legacy_version}.json" \
    "$release_root/profiles/ark_dyndata_pack_v${legacy_version}.json.qz"
done

provenance_file="$release_root/CI_ARTIFACT_PROVENANCE.md"
{
  echo '# Automatic CI release artifact provenance'
  echo
  echo "Release commit: \`$GITHUB_SHA\`"
  echo "Manual template: \`$manual_tag\` / \`$manual_asset_name\` / $manual_published_at"
  echo "QADS runtime: $qads_provenance"
  echo
  echo '| Artifact | Source commit | Actions run | Created at |'
  echo '| --- | --- | ---: | --- |'
  for artifact_name in "${expected_artifacts[@]}"; do
    printf '| `%s` | `%s` | `%s` | %s |\n' \
      "$artifact_name" \
      "${artifact_source_shas[$artifact_name]}" \
      "${artifact_run_ids[$artifact_name]}" \
      "${artifact_created_times[$artifact_name]}"
  done
} > "$provenance_file"

readonly -a required_release_paths=(
  'Ksword5.1.exe'
  'Launcher.exe'
  'Taskbar.exe'
  'KswordHUD.exe'
  'KswordCLI.exe'
  'APIMonitor_x64.dll'
  'qtadvanceddocking.dll'
  'KswordARKLight.exe'
  'KswordARK.sys'
  'KswordARKDriver.inf'
  'KswordARKStorageController.inf'
  'KswordARKStorageController.cat'
  'KswordARKDriver/KswordARK.sys'
  'KswordARKDriver/KswordARKDriver.inf'
  'KswordARKDriver/KswordARKStorageController.inf'
  'KswordARKDriver/KswordARKStorageController.cat'
  'LICENSE'
  'COMMUNITY_COVENANT.md'
  'languages/zh-CN.json'
  'languages/en-US.json'
  'platforms/qwindows.dll'
  'profiles/ark_dyndata_pack_v4.json.qz'
  'profiles/launcher_support_manifest.json'
)
for required_path in "${required_release_paths[@]}"; do
  if [[ ! -f "$release_root/$required_path" ]]; then
    echo "Aggregated Release/ package is missing $required_path." >&2
    exit 1
  fi
done

aggregate_archive="$release_output_root/KswordARK-CI-$short_sha.7z"
(
  cd "$release_stage_root"
  "$seven_zip" a -t7z -mx=9 -mmt=on "$aggregate_archive" Release
)
"$seven_zip" t "$aggregate_archive"
if [[ ! -s "$aggregate_archive" ]]; then
  echo 'Aggregated automatic release archive is empty.' >&2
  exit 1
fi

push_text="$(
  gh_api_read_with_retry "commit text for $GITHUB_SHA" \
    -H 'Accept: application/vnd.github+json' \
    "/repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA" \
    --jq '.commit.message | split("\n")[0]'
)" || {
  exit 1
}
if [[ -z "$push_text" ]]; then
  push_text='(no commit text)'
fi

release_title="[CI Build] $short_sha $push_text"
release_tag="${automatic_tag_prefix}${short_sha}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT:-1}"
aggregate_asset_name="$(basename "$aggregate_archive")"
setup_asset_name='KswordSetup-unsigned-Release.zip'
aggregate_download_url="https://github.com/$GITHUB_REPOSITORY/releases/download/$release_tag/$aggregate_asset_name"
setup_download_url="https://github.com/$GITHUB_REPOSITORY/releases/download/$release_tag/$setup_asset_name"
aggregate_badge_url='https://img.shields.io/badge/Download-Full%207z-2ea44f?style=for-the-badge&logo=github'
setup_badge_url='https://img.shields.io/badge/Download-Setup%20ZIP-0969da?style=for-the-badge&logo=github'

{
  echo '> [!CAUTION]'
  echo "> $warning_text"
  echo
  echo '> [!IMPORTANT]'
  echo '> 此预发行版由 GitHub Actions 自动生成，其中包含未经签名的 CI 构建产物。'
  echo
  echo '## 下载说明'
  echo
  echo '> [!TIP]'
  echo '> 普通使用请下载完整 7z 整包；仅需要安装器时可单独下载 Setup ZIP。'
  echo
  echo "[![下载完整 7z 整包]($aggregate_badge_url)]($aggregate_download_url) [![下载 Setup ZIP]($setup_badge_url)]($setup_download_url)"
  echo
  echo '> [!NOTE]'
  echo "> \`$aggregate_asset_name\` 是以 \`Release/\` 为根目录的完整聚合包，布局与手工发行版一致。"
  echo '> 其余 `.zip` 是主程序、Setup、ARKLight、Cheat Engine 插件/Launcher 和 Driver 模块分别构建的原始 CI 产物。'
  echo
  echo "- 提交：\`$GITHUB_SHA\`"
  echo "- CI：https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
  echo "- Driver CI：https://github.com/$GITHUB_REPOSITORY/actions/runs/$driver_run_id"
  echo "- 手工发行模板：\`$manual_tag\` / \`$manual_asset_name\`"
  echo
  echo '> [!IMPORTANT]'
  echo '> 各资产的提交与工作流来源详见压缩包内的 `Release/CI_ARTIFACT_PROVENANCE.md`。'
} > "$release_notes"

release_url="$({
  gh release create "$release_tag" "$aggregate_archive" "${module_archives[@]}" \
    --repo "$GITHUB_REPOSITORY" \
    --target "$GITHUB_SHA" \
    --title "$release_title" \
    --notes-file "$release_notes" \
    --prerelease
} 2>&1)" || {
  echo "Unable to create automatic prerelease: $release_url" >&2
  exit 1
}
echo "Created automatic prerelease: $release_url"

# Delete only releases carrying both of our automatic markers. Sort explicitly
# by creation timestamp so exactly the newest three automatic releases remain;
# manual prereleases and all normal releases are outside this cleanup scope.
mapfile -t automatic_releases < <(
  gh_api_read_with_retry 'automatic prerelease retention' --paginate \
    -H 'Accept: application/vnd.github+json' \
    "/repos/$GITHUB_REPOSITORY/releases?per_page=100" \
    --jq '.[] | select(.draft == false and .prerelease == true and (.tag_name | startswith("ci-build-")) and ((.name // "") | startswith("[CI Build] "))) | [.created_at, .tag_name] | @tsv' \
    | sort -r
)

for stale_release in "${automatic_releases[@]:retained_release_count}"; do
  stale_tag="${stale_release#*$'\t'}"
  echo "Deleting stale automatic prerelease: $stale_tag"
  if ! gh release delete "$stale_tag" \
    --repo "$GITHUB_REPOSITORY" \
    --cleanup-tag \
    --yes; then
    echo "Release published; unable to delete stale automatic prerelease: $stale_tag" >&2
  fi
done

{
  echo '### Automatic prerelease'
  echo
  echo "- Release: $release_url"
  echo "- Title: $release_title"
  echo "- Aggregate asset: $(basename "$aggregate_archive")"
  echo "- Module ZIP assets: ${#module_archives[@]}"
  echo "- Retention: newest $retained_release_count automatic prereleases"
} >> "$GITHUB_STEP_SUMMARY"

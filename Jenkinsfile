pipeline {
    agent any

    options {
        timestamps()
        skipDefaultCheckout(true)
        disableConcurrentBuilds()
        disableRestartFromStage()
    }

    parameters {
        choice(
            name: 'DEPLOYMENT_MODE',
            choices: ['DEPLOY', 'ROLLBACK'],
            description: 'Build a new release or deploy a verified previous image'
        )

        choice(
            name: 'ROLLBACK_IMAGE_VERSION',
            choices: ['30', '46'],
            description: 'Previous image version. Used only in ROLLBACK mode.'
        )
    }

    environment {
        PYTHONUNBUFFERED = '1'
        VENV_DIR = '.jenkins-venv'
        IMAGE_NAME = 'devsecops-flask-app'
    }

    stages {

        // STAGE 1: GITHUB CHECKOUT
        stage('Checkout Source Code') {
            steps {
                sh '''
                    set -eu

                    rm -f -- \
                        coverage.xml \
                        trivy-report.json \
                        trivy-image-report.json \
                        sbom.cdx.json \
                        rollback-baseline-report.json \
                        release-image-sbom.cdx.json \
                        release-metadata.txt \
                        release-evidence.sha256 \
                        zap-reports/zap-report.json \
                        zap-reports/zap-report.html \
                        zap-reports/zap-report.md \
                        zap-reports/zap_out.json \
                        zap-reports/zap.yaml

                    echo "Previous build reports cleared"
                '''

                checkout scm

                sh '''
                    set -e
                    git log -1 --oneline
                '''
            }
        }

        // STAGE 2: GITLEAKS SECRET SCANNING
        stage('GitLeaks Secret Scanning') {
            steps {
                sh '''
                    set -e

                    echo "Starting GitLeaks secret scanning..."

                    mkdir -p security-reports
                    rm -f security-reports/gitleaks-report.json

                    /usr/bin/gitleaks detect \
                        --source . \
                        --report-format json \
                        --report-path security-reports/gitleaks-report.json \
                        --redact \
                        --no-banner

                    echo "GitLeaks security gate passed: no secrets detected"
                '''
            }

            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed gitleaks')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                always {
                    archiveArtifacts(
                        artifacts: 'security-reports/gitleaks-report.json',
                        allowEmptyArchive: true,
                        fingerprint: true
                    )
                }
            }
        }

        // STAGE 3: CHECKOV IAC SECURITY SCANNING
        stage('Checkov IaC Security Scanning') {
            steps {
                sh '''
                    set -e
                    mkdir -p security-reports
                    rm -f security-reports/checkov-report.json
                    echo "Starting Checkov IaC security scanning..."
                    /usr/local/bin/checkov -f Dockerfile --framework dockerfile --output json > security-reports/checkov-report.json
                    python3 -m json.tool security-reports/checkov-report.json > /dev/null
                    echo "Checkov IaC security gate passed"
                '''
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed checkov_docker')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                always {
                    archiveArtifacts(
                        artifacts: 'security-reports/checkov-report.json',
                        allowEmptyArchive: true,
                        fingerprint: true
                    )
                }
            }
        }

        // STAGE 4: TERRAFORM FORMAT CHECK
        stage('Terraform Format Check') {
            steps {
                sh '''
                    set -e
                    terraform -chdir=terraform fmt -check
                    echo "Terraform formatting passed"
                '''
            }
        }

        // STAGE 5: CUSTOM TERRAFORM POLICY SCAN AND COVERAGE GATE
        stage('Checkov Terraform Security Gate') {
            steps {
                sh '''
                    set -e
                    umask 077
                    mkdir -p security-reports
                    rm -f security-reports/checkov-terraform-report.json
                    /usr/local/bin/checkov \
                        -d terraform \
                        --framework terraform \
                        --external-checks-dir "$PWD/security-policies/checkov" \
                        --check CKV_CUSTOM_DOCKER_1,CKV_CUSTOM_DOCKER_2,CKV_CUSTOM_DOCKER_3,CKV_CUSTOM_DOCKER_4,CKV_CUSTOM_DOCKER_5,CKV_CUSTOM_DOCKER_6,CKV_CUSTOM_DOCKER_7 \
                        --output json \
                        > security-reports/checkov-terraform-report.json
                    python3 scripts/terraform_security_gate.py
                '''
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed checkov_terraform')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                always {
                    archiveArtifacts(
                        artifacts: 'security-reports/checkov-terraform-report.json',
                        allowEmptyArchive: true,
                        fingerprint: true
                    )
                }
            }
        }

        // STAGE 6: PYTHON ENVIRONMENT
        stage('Setup Python Environment') {
            steps {
                sh '''
                    set -e

                    python3 -m venv "${VENV_DIR}"

                    "${VENV_DIR}/bin/python" -m pip install --upgrade pip

                    "${VENV_DIR}/bin/python" -m pip install \
                        -r requirements.txt

                    "${VENV_DIR}/bin/python" -m pip install pytest-cov==7.1.0 coverage==7.17.3

                    echo "Python environment ready"
                '''
            }
        }

        // STAGE 7: APPLICATION, SECURITY GATE AND CHECKOV POLICY TESTS
        stage('Unit Tests and Coverage') {
            steps {
                withEnv([
                    'SECRET_KEY=jenkins-ci-test-only-secret-key-not-for-production'
                ]) {
                    sh '''
                        set -eu
                        umask 077
                        test -f .coveragerc
                        test -f policy_tests/test_checkov_policies.py
                        test -x /opt/checkov/venv/bin/python

                        # Do not reuse coverage data from earlier builds.
                        rm -f .coverage .coverage.* coverage.xml
                        unset COVERAGE_FILE

                        echo "Running Flask and Terraform security gate tests..."
                        "${VENV_DIR}/bin/python" -m pytest tests/ -v \\
                            --cov=app \\
                            --cov=forms \\
                            --cov=models \\
                            --cov="$PWD/scripts" \\
                            --cov="$PWD/security-policies/checkov" \\
                            --cov-config="$PWD/.coveragerc" \\
                            --cov-report=term-missing

                        test -s .coverage

                        # Use Checkov's installed environment for its policy classes.
                        # Install coverage into an isolated temporary directory, not /opt/checkov.
                        POLICY_TOOLS=$(mktemp -d)
                        trap 'rm -rf -- "$POLICY_TOOLS"' EXIT
                        "${VENV_DIR}/bin/python" -m pip install \\
                            --no-deps --target "$POLICY_TOOLS" coverage==7.17.3
                        printf '[run]\\n' > "$POLICY_TOOLS/policy.coveragerc"

                        echo "Running custom Checkov policy tests..."
                        COVERAGE_FILE="$PWD/.coverage.policies" \\
                        PYTHONPATH="$POLICY_TOOLS" \\
                        /opt/checkov/venv/bin/python -m coverage run \\
                            --rcfile="$POLICY_TOOLS/policy.coveragerc" \\
                            --source=security-policies/checkov \\
                            -m unittest discover -s policy_tests -v

                        test -s .coverage.policies
                        echo "Combining application and custom policy coverage..."
                        "${VENV_DIR}/bin/python" -m coverage combine --append .coverage.policies
                        "${VENV_DIR}/bin/python" -m coverage report -m
                        "${VENV_DIR}/bin/python" -m coverage xml -o coverage.xml
                        test -s coverage.xml

                        # Ensure the XML contains the actual security modules and covered lines.
                        "${VENV_DIR}/bin/python" -c 'import xml.etree.ElementTree as ET; root = ET.parse("coverage.xml").getroot(); files = {c.attrib["filename"]: c for c in root.findall(".//class")}; expected = ("scripts/terraform_security_gate.py", "security-policies/checkov/docker_security.py", "security-policies/checkov/no_privileged.py"); print("Coverage XML files:", *sorted(files), sep=chr(10)); missing = [p for p in expected if p not in files or not any(int(l.attrib.get("hits", "0")) > 0 for l in files[p].findall(".//line"))]; raise SystemExit("Missing or uncovered security modules: " + ", ".join(missing) if missing else 0)'

                        echo "Application, security gate and custom policy tests completed"
                    '''
                }
            }
        }

        // STAGE 8: SONARQUBE CLOUD SAST
        stage('SonarQube Cloud SAST') {
            steps {
                script {
                    def scannerHome = tool 'SonarScanner'

                    withSonarQubeEnv('SonarCloud') {
                        sh """
                            "${scannerHome}/bin/sonar-scanner"
                        """
                    }
                }
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed sonarcloud')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 9: TRIVY SCA REPORT
        stage('Trivy SCA - Vulnerability Report') {
            steps {
                sh '''
                    set -e

                    trivy fs \
                        --scanners vuln \
                        --severity HIGH,CRITICAL \
                        --skip-dirs venv \
                        --skip-dirs .jenkins-venv \
                        --skip-dirs .scannerwork \
                        --skip-dirs instance \
                        --format json \
                        --output trivy-report.json \
                        --exit-code 0 \
                        .

                    echo "Trivy vulnerability report generated"
                '''
            }
            post {
                success {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py vulnerability_summary trivy_sca_report')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py scanner_failed trivy_sca_report')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 10: TRIVY SCA SECURITY GATE
        stage('Trivy SCA - Security Gate') {
            steps {
                sh '''
                    set -e

                    trivy fs \
                        --scanners vuln \
                        --severity CRITICAL \
                        --skip-dirs venv \
                        --skip-dirs .jenkins-venv \
                        --skip-dirs .scannerwork \
                        --skip-dirs instance \
                        --exit-code 1 \
                        .

                    echo "Trivy SCA security gate passed"
                '''
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed trivy_sca_gate')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 11: SOFTWARE BILL OF MATERIALS
        stage('Syft SBOM Generation') {
            steps {
                sh '''
                    set -e

                    /usr/local/bin/syft dir:. \
                        --exclude './venv/**' \
                        --exclude './.jenkins-venv/**' \
                        --exclude './instance/**' \
                        --exclude './.scannerwork/**' \
                        --exclude './.git/**' \
                        -o cyclonedx-json=sbom.cdx.json

                    python3 -m json.tool sbom.cdx.json > /dev/null

                    echo "CycloneDX SBOM generated successfully"
                    ls -lh sbom.cdx.json
                '''
            }
        }

        // STAGE 12: DOCKER IMAGE BUILD OR ROLLBACK SELECTION
        stage('Docker Image Build or Selection') {
            steps {
                script {
                    def mode = params.DEPLOYMENT_MODE ?: 'DEPLOY'
                    def expectedId = null

                    if (!(mode in ['DEPLOY', 'ROLLBACK'])) {
                        error('Invalid deployment mode')
                    }

                    env.RELEASE_MODE = mode

                    if (mode == 'DEPLOY') {
                        env.DEPLOY_IMAGE = "${env.IMAGE_NAME}:${env.BUILD_NUMBER}"

                        sh '''
                            set -eu

                            docker build -t "$DEPLOY_IMAGE" .

                            echo "Docker image built successfully"
                        '''
                    } else {
                        def approvedImages = [
                            '30': 'sha256:b60b7ac2b15c886b6d6fb7f3b675e03d1d1fee9f2c9c41317c09ade5b066423b',
                            '46': 'sha256:59e88ec524c25bdeb67e1de8670735a6bc4a1b11b55913647d5ba0414816ed52'
                        ]

                        def version = params.ROLLBACK_IMAGE_VERSION

                        if (!approvedImages.containsKey(version)) {
                            error('Unauthorized rollback image version')
                        }

                        expectedId = approvedImages[version]

                        env.DEPLOY_IMAGE = "${env.IMAGE_NAME}:${version}"

                        echo "ROLLBACK MODE: Existing image selected"
                        echo "Docker image build skipped"
                    }

                    env.DEPLOY_IMAGE_ID = sh(
                        script: '''
                            docker image inspect "$DEPLOY_IMAGE" --format '{{.Id}}'
                        ''',
                        returnStdout: true
                    ).trim()

                    if (!(env.DEPLOY_IMAGE_ID ==~ /sha256:[0-9a-f]{64}/)) {
                        error('Invalid deployment image identity')
                    }

                    if (mode == 'ROLLBACK') {
                        if (env.DEPLOY_IMAGE_ID != expectedId) {
                            error('Rollback image identity mismatch')
                        }

                        def runningId = sh(
                            script: "docker container inspect devsecops-terraform-test --format '{{.Image}}'",
                            returnStdout: true
                        ).trim()

                        if (runningId == env.DEPLOY_IMAGE_ID) {
                            error('Selected rollback image is already deployed')
                        }

                        echo "Rollback image identity: VERIFIED"
                    }

                    echo "Deployment mode: ${env.RELEASE_MODE}"
                    echo "Selected image: ${env.DEPLOY_IMAGE}"
                    echo "Selected image ID: ${env.DEPLOY_IMAGE_ID}"
                }
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed release_selection')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 13: TRIVY DOCKER IMAGE REPORT
        stage('Trivy Docker Image Scan') {
            steps {
                sh '''
                    set -e

                    bash scripts/verify_selected_image.sh

                    rm -f -- trivy-image-report.json

                    trivy image --image-src docker \
                        --scanners vuln \
                        --severity HIGH,CRITICAL \
                        --format json \
                        --output trivy-image-report.json \
                        --exit-code 0 \
                        "${DEPLOY_IMAGE}"

                    bash scripts/verify_selected_image.sh

                    echo "Docker image vulnerability report generated"
                '''
            }
            post {
                success {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py vulnerability_summary trivy_image_report')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py scanner_failed trivy_image_report')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 14: DOCKER IMAGE SECURITY GATE
        stage('Trivy Docker Image Security Gate') {
            steps {
                sh '''
                    set -e

                    bash scripts/verify_selected_image.sh

                    trivy image --image-src docker \
                        --scanners vuln \
                        --severity CRITICAL \
                        --exit-code 1 \
                        "${DEPLOY_IMAGE}"

                    bash scripts/verify_selected_image.sh

                    bash scripts/verify_release_security.sh

                    echo "Docker image security gate passed"
                '''

                script {
                    env.RELEASE_EVIDENCE_SHA256 = sh(
                        script: 'bash scripts/release_evidence.sh seal',
                        returnStdout: true
                    ).trim()

                    if (!(env.RELEASE_EVIDENCE_SHA256 ==~ /[0-9a-f]{64}/)) {
                        error('Invalid release evidence fingerprint')
                    }

                    echo "Release evidence SHA-256: ${env.RELEASE_EVIDENCE_SHA256}"

                    sh 'bash scripts/release_evidence.sh verify'
                }
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed trivy_image_gate')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 15: TERRAFORM BACKEND VALIDATION AND PLAN ONLY
        stage('Terraform Init and Plan') {
            steps {
                withCredentials([
                    string(
                        credentialsId: 'devsecops-terraform-secret-key',
                        variable: 'TF_VAR_secret_key'
                    )
                ]) {
                    dir('terraform') {
                        sh '''
                            set +x
                            set -eu
                            umask 077

                            STATE=/var/lib/jenkins/terraform-state/devsecops-flask/terraform.tfstate
                            test -s "$STATE" && test -r "$STATE" && test -w "$STATE" || {
                                echo "Expected Jenkins Terraform state is unavailable"
                                exit 1
                            }

                            # Keep provider cache, backend metadata and plan output outside the workspace.
                            STATE_HASH_BEFORE=$(sha256sum "$STATE")

                            BASELINE_CONTAINER_ID=$(docker container inspect devsecops-terraform-test --format '{{.Id}}')

                            TF_DATA_DIR=$(mktemp -d)
                            export TF_DATA_DIR
                            trap 'rm -rf -- "$TF_DATA_DIR"' EXIT

                            terraform init -input=false -reconfigure -lockfile=readonly -no-color
                            terraform validate -no-color
                            STATE_ENTRIES=$(terraform state list)
                            for resource in data.docker_image.flask_image docker_container.flask_app docker_network.flask_network docker_volume.flask_data; do
                                printf '%s\\n' "$STATE_ENTRIES" | grep -Fxq "$resource" || {
                                    echo "Missing expected state entry: $resource"
                                    exit 1
                                }
                            done
                            echo "Existing Terraform state verified"

                            # Dynamically identify the deployed Terraform image.
                            BASELINE_IMAGE=$(python3 -c '
import json
import re
import sys

with open(sys.argv[1]) as file:
    state = json.load(file)

images = [
    instance["attributes"]
    for resource in state["resources"]
    if resource["type"] == "docker_image"
    and resource["name"] == "flask_image"
    and resource["mode"] == "data"
    and not resource.get("module")
    for instance in resource["instances"]
]

if len(images) != 1:
    sys.exit("Expected exactly one Terraform image entry")

tag = images[0].get("name")

if not isinstance(tag, str) or not re.fullmatch(
    re.escape(sys.argv[2]) + ":[0-9]+", tag
):
    sys.exit("Invalid deployed image tag")

print(tag)
' "$STATE" "$IMAGE_NAME")

                            echo "Current Terraform image: $BASELINE_IMAGE"
                            echo "Candidate Docker image: ${DEPLOY_IMAGE}"

                            BASELINE_ID=$(docker image inspect "$BASELINE_IMAGE" --format '{{.Id}}')

                            RUNNING_ID=$(docker container inspect devsecops-terraform-test --format '{{.Image}}')

                            if [ "$BASELINE_ID" != "$RUNNING_ID" ]; then
                                echo "ERROR: Running container image mismatch"
                                exit 1
                            fi

                            echo "Deployed image identity verified"

                            # Detect infrastructure drift.
                            BASELINE_LOG="$TF_DATA_DIR/baseline.log"
                            rc=0

                            TF_VAR_image_name="$BASELINE_IMAGE" terraform plan -out="$TF_DATA_DIR/baseline.tfplan" \
                                -input=false -no-color -detailed-exitcode -lock-timeout=30s \
                                > "$BASELINE_LOG" 2>&1 || rc=$?
                            grep -E '^(Plan:|No changes[.]|  # )' "$BASELINE_LOG" || true
                            echo "Baseline Terraform plan exit code: $rc"
                            if [ "$rc" -ne 0 ]; then
                                echo "Baseline plan must return 0; investigate drift or planning errors"
                                exit 1
                            fi

                            # Generate and validate the exact candidate plan.
                            CANDIDATE_IMAGE="${DEPLOY_IMAGE}"
                            bash ../scripts/verify_selected_image.sh

                            CANDIDATE_ID=$(docker image inspect "$CANDIDATE_IMAGE" --format '{{.Id}}')
                            test "$CANDIDATE_ID" = "$DEPLOY_IMAGE_ID"

                            CANDIDATE_PLAN="$TF_DATA_DIR/candidate.tfplan"
                            CANDIDATE_JSON="$TF_DATA_DIR/candidate.json"
                            CANDIDATE_LOG="$TF_DATA_DIR/candidate.log"

                            rc=0

                            TF_VAR_image_name="$CANDIDATE_IMAGE" terraform plan -input=false -no-color -detailed-exitcode -lock-timeout=30s -out="$CANDIDATE_PLAN" > "$CANDIDATE_LOG" 2>&1 || rc=$?

                            echo "Candidate Terraform plan exit code: $rc"

                            case "$rc" in
                                0|2)
                                    echo "Candidate plan generated successfully"
                                    ;;
                                *)
                                    echo "Candidate Terraform plan failed"
                                    exit 1
                                    ;;
                            esac

                            test -s "$CANDIDATE_PLAN"

                            grep -E '^(Plan:|No changes[.])' "$CANDIDATE_LOG" || true

                            terraform show -json "$CANDIDATE_PLAN" > "$CANDIDATE_JSON" 2> "$TF_DATA_DIR/show.log"

                            test -s "$CANDIDATE_JSON"

                            chmod 600 "$CANDIDATE_PLAN" "$CANDIDATE_JSON"

                            terraform show -json "$TF_DATA_DIR/baseline.tfplan" > "$TF_DATA_DIR/baseline.json" 2> "$TF_DATA_DIR/baseline-show.log"

                            chmod 600 "$TF_DATA_DIR/baseline.tfplan" "$TF_DATA_DIR/baseline.json"

                            for PLAN_JSON in "$TF_DATA_DIR/baseline.json" "$CANDIDATE_JSON"; do

                            echo "Terraform plan diagnostic summary: $(basename "$PLAN_JSON")"

                            python3 -c '
import json
import sys

plan = json.load(sys.stdin)

allowed_addresses = {
    "docker_container.flask_app",
    "docker_network.flask_network",
    "docker_volume.flask_data",
    "data.docker_image.flask_image"
}

allowed_actions = {
    "no-op", "create", "delete", "update", "read"
}

for section in ("resource_drift", "resource_changes"):
    entries = plan.get(section, [])

    print(section, "count:", len(entries))

    for item in entries:
        address = item.get("address")

        if address not in allowed_addresses:
            address = "UNKNOWN_RESOURCE"

        change = item.get("change", {})
        actions = change.get("actions", [])

        safe_actions = [
            action if action in allowed_actions
            else "UNKNOWN_ACTION"
            for action in actions
        ]

        before = change.get("before") or {}
        after = change.get("after") or {}

        import re

        changed = []

        for key in sorted(before.keys() | after.keys()):

            different = (
                key not in before
                or key not in after
                or json.dumps(before[key], sort_keys=True)
                != json.dumps(after[key], sort_keys=True)
            )

            if different:
                if re.fullmatch("[a-zA-Z_][a-zA-Z0-9_]{0,79}", key):
                    changed.append(key)
                else:
                    changed.append("UNKNOWN_ATTRIBUTE")

        def value_shape(values, key):
            if key not in values:
                return "MISSING"

            value = values[key]

            if value is None:
                return "NULL"

            if isinstance(value, list) and not value:
                return "EMPTY_LIST"

            if isinstance(value, dict) and not value:
                return "EMPTY_MAP"

            return "NON_EMPTY_OR_OTHER"

        if section == "resource_drift":

            normalization_only = bool(changed)

            for key in changed:

                old_shape = value_shape(before, key)
                new_shape = value_shape(after, key)

                equivalent = (
                    {old_shape, new_shape} == {"NULL", "EMPTY_LIST"}
                    or
                    {old_shape, new_shape} == {"NULL", "EMPTY_MAP"}
                )

                normalization_only = normalization_only and equivalent

                print(
                    "Attribute:", key,
                    "| Before:", old_shape,
                    "| After:", new_shape,
                    "| Empty normalization:", equivalent
                )

            print("Empty normalization only:", normalization_only)

        print("Before and after identical:", before == after)
        print("Identity metadata identical:",
              change.get("before_identity") == change.get("after_identity"))

        print("Resource:", address)
        print("Actions:", safe_actions)
        print("Changed attribute names:", changed)
' < "$PLAN_JSON"

                            done

                            echo "Validating saved Terraform plan..."

                            python3 ../scripts/terraform_plan_gate.py "$CANDIDATE_ID" < "$CANDIDATE_JSON"

                            echo "Saved Terraform plan validated successfully"

                            # Retain only the validated binary plan.
                            case "$BUILD_NUMBER" in
                                ''|*[!0-9]*) exit 1 ;;
                            esac

                            test "$STATE_HASH_BEFORE" = "$(sha256sum "$STATE")"

                            APPROVAL_DIR="/var/lib/jenkins/terraform-state/devsecops-flask/approval-build-$BUILD_NUMBER"

                            mkdir -m 700 -- "$APPROVAL_DIR"

                            install -m 600 "$CANDIDATE_PLAN" "$APPROVAL_DIR/candidate.tfplan"

                            cmp -s "$CANDIDATE_PLAN" "$APPROVAL_DIR/candidate.tfplan"

                            echo "$CANDIDATE_ID" > "$APPROVAL_DIR/candidate-image-id"

                            echo "$BASELINE_CONTAINER_ID" > "$APPROVAL_DIR/baseline-container-id"

                            (
                                cd "$APPROVAL_DIR"
                                sha256sum candidate.tfplan
                                echo "$STATE_HASH_BEFORE"
                            ) > "$APPROVAL_DIR/SHA256SUMS"

                            chmod 600 "$APPROVAL_DIR/SHA256SUMS"

                            mkdir -m 700 "$APPROVAL_DIR/terraform-data"

                            install -m 600 "$TF_DATA_DIR/terraform.tfstate" "$APPROVAL_DIR/terraform-data/terraform.tfstate"

                            cp -aL "$TF_DATA_DIR/providers" "$APPROVAL_DIR/terraform-data/providers"

                            chmod -R go-rwx "$APPROVAL_DIR/terraform-data"

                            bash "$WORKSPACE/scripts/terraform_provider_manifest.sh" "$APPROVAL_DIR/terraform-data" > "$APPROVAL_DIR/provider-environment.sha256"

                            chmod 600 "$APPROVAL_DIR/provider-environment.sha256"

                            echo "Initialized Terraform provider retained securely"

                            echo "Terraform provider integrity manifest generated"

                            echo "Validated Terraform plan retained securely"
                            echo "Terraform plan SHA-256 fingerprint:"
                            sha256sum "$APPROVAL_DIR/candidate.tfplan"

                            echo "No Terraform apply performed"
                        '''
                    }
                }
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed terraform_plan')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 16: DEPLOY FLASK TO STAGING
        stage('Deploy Flask to Staging') {
            steps {
                sh '''
                    set -eu
                    bash scripts/verify_selected_image.sh

                    set -e

                    echo "Deploying Flask application to staging..."

                    docker rm -f devsecops-flask-staging \
                        2>/dev/null || true

                    # Avoid exposing the generated staging secret in shell traces or command arguments.
                    set +x
                    SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
                    export SECRET_KEY
                    docker run -d \
                        --name devsecops-flask-staging \
                        --restart unless-stopped \
                        -p 127.0.0.1:5050:5000 \
                        -e SECRET_KEY \
                        "${DEPLOY_IMAGE_ID}"
                    unset SECRET_KEY

                    echo "Waiting for staging health check..."

                    HEALTHY=0

                    for i in $(seq 1 30); do
                        if docker exec devsecops-flask-staging \
                            python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)" \
                            >/dev/null 2>&1; then

                            HEALTHY=1
                            break
                        fi

                        sleep 2
                    done

                    if [ "$HEALTHY" -ne 1 ]; then
                        echo "Staging deployment failed"
                        docker logs devsecops-flask-staging
                        exit 1
                    fi

                    echo "Staging deployment successful"
                    docker ps --filter name=devsecops-flask-staging
                '''
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py staging_deployment_failed staging')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 17: POST-DEPLOYMENT DAST
        stage('OWASP ZAP Post-Deployment DAST') {
            steps {
                sh '''
                    set -e

                    echo "Starting OWASP ZAP post-deployment DAST scan..."

                    test -f scripts/run-zap-staging.sh

                    bash scripts/run-zap-staging.sh

                    echo "Generated ZAP reports:"
                    ls -lh zap-reports/

                    test -s zap-reports/zap-report.html
                    test -s zap-reports/zap-report.json
                    test -s zap-reports/zap-report.md

                    echo "Post-deployment DAST scan completed"
                '''
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py scanner_failed zap_scan')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

        // STAGE 18: DAST SECURITY GATE
        stage('DAST Security Gate') {
            steps {
                sh '''
                    set -eu

                    echo "Starting DAST security gate..."

                    test -s zap-reports/zap-report.json

                    python3 scripts/dast_security_gate.py                         < zap-reports/zap-report.json

                    echo "DAST security policy satisfied"
                '''
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed dast_gate')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }


        // STAGE 19: MANUAL DEPLOYMENT APPROVAL
        stage('Manual Deployment Approval') {
            steps {
                script {
                    def planHash = sh(
                        script: 'bash scripts/verify_deployment_approval.sh',
                        returnStdout: true
                    ).trim()

                    if (!(planHash ==~ /[0-9a-f]{64}/)) {
                        error('Invalid saved-plan fingerprint')
                    }

                    echo "Deployment mode: ${env.RELEASE_MODE}"
                    echo "Candidate image: ${env.DEPLOY_IMAGE}"
                    echo "Candidate image ID: ${env.DEPLOY_IMAGE_ID}"
                    echo "Verified plan SHA-256: ${planHash}"
                    def contextHash = sh(
                        script: 'bash scripts/verify_deployment_approval.sh --context',
                        returnStdout: true
                    ).trim()

                    if (!(contextHash ==~ /[0-9a-f]{64}/)) {
                        error('Invalid deployment context fingerprint')
                    }

                    echo "Deployment context SHA-256: ${contextHash}"

                    echo "Awaiting manual deployment approval"
                    echo "ACTUAL DEPLOYMENT: Terraform test environment on port 5052"

                    def approver = timeout(time: 10, unit: 'MINUTES') {
                        input(
                            id: 'DeploymentApproval',
                            message: "Approve ACTUAL ${env.RELEASE_MODE} for ${env.DEPLOY_IMAGE}? Plan SHA-256: ${planHash}",
                            ok: 'Approve Actual Deployment',
                            submitter: 'Aadith',
                            submitterParameter: 'APPROVED_BY'
                        )
                    }

                    echo "Deployment approved by: ${approver}"

                    def verifiedHash = sh(
                        script: 'bash scripts/verify_deployment_approval.sh',
                        returnStdout: true
                    ).trim()

                    if (planHash != verifiedHash) {
                        error('Approved Terraform plan fingerprint changed')
                    }

                    def verifiedContext = sh(
                        script: 'bash scripts/verify_deployment_approval.sh --context',
                        returnStdout: true
                    ).trim()

                    if (contextHash != verifiedContext) {
                        error('Approved deployment context changed')
                    }

                    env.APPROVED_CONTEXT_SHA256 = verifiedContext

                    env.APPROVED_PLAN_SHA256 = verifiedHash

                    echo "Approved plan integrity: VERIFIED"
                    echo "Candidate image identity: VERIFIED"
                    echo "Terraform state integrity: VERIFIED"
                    echo "Manual deployment approval: PASSED"
                    echo "Approval complete - Deployment pending final verification"
                }
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed approval_verification')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                aborted {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py approval_interrupted deployment_approval')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }


        // STAGE 20: PRE-DEPLOYMENT BACKUP
        stage('Pre-Deployment Backup') {
            steps {
                sh '''
                    set -eu

                    echo "Starting automated pre-deployment backup..."

                    test -n "$APPROVED_PLAN_SHA256"

                    bash scripts/pre_deployment_backup.sh

                    echo "Pre-deployment backup completed"
                    echo "Backup completed - Terraform deployment pending"
                '''
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py deployment_precheck_failed backup')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }


        // STAGE 21: PRE-APPLY SECURITY VERIFICATION
        stage('Pre-Apply Security Verification') {
            steps {
                withCredentials([
                    string(
                        credentialsId: 'devsecops-terraform-secret-key',
                        variable: 'TF_VAR_secret_key'
                    )
                ]) {
                    timeout(time: 5, unit: 'MINUTES') {
                        sh '''
                            set +x
                            set -eu

                            bash scripts/pre_apply_verification.sh

                            echo "Final pre-apply verification completed"
                            echo "Verification completed - Terraform deployment pending"
                        '''
                    }
                }
            }
            post {
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py security_gate_failed pre_apply')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }


        // STAGE 22: SECURE TERRAFORM APPLY
        stage('Secure Terraform Apply') {
            steps {
                withCredentials([
                    string(
                        credentialsId: 'devsecops-terraform-secret-key',
                        variable: 'TF_VAR_secret_key'
                    )
                ]) {
                    sh '''
                        set +x
                        set -eu

                        test -n "$APPROVED_PLAN_SHA256"
                        test -n "$APPROVED_CONTEXT_SHA256"

                        bash scripts/pre_apply_verification.sh --apply
                    '''
                }
            }
            post {
                success {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py deployment_verified secure_apply')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                failure {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py deployment_stage_failed secure_apply')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
                aborted {
                    script {
                        def socRc = sh(returnStatus: true, script: 'python3 scripts/jenkins_security_event.py deployment_interrupted secure_apply')
                        if (socRc != 0) { echo 'WARNING: SOC telemetry could not be recorded' }
                    }
                }
            }
        }

    }

    post {
        cleanup {
            sh '''
                set -eu

                case "$BUILD_NUMBER" in
                    ''|*[!0-9]*) exit 1 ;;
                esac

                APPROVAL_DIR="/var/lib/jenkins/terraform-state/devsecops-flask/approval-build-$BUILD_NUMBER"

                if [ -d "$APPROVAL_DIR" ] && [ ! -L "$APPROVAL_DIR" ]; then
                    rm -rf -- "$APPROVAL_DIR"
                    echo "Temporary deployment approval files cleaned up"
                fi
            '''
        }

        always {
            archiveArtifacts(
                artifacts: 'coverage.xml,trivy-report.json,trivy-image-report.json,sbom.cdx.json,zap-reports/*,rollback-baseline-report.json,release-image-sbom.cdx.json,release-metadata.txt,release-evidence.sha256',
                allowEmptyArchive: true
            )
        }

        success {
            echo '''
                ==========================================
                  DEVSECOPS PIPELINE SUCCESSFUL
                ==========================================
                GitHub Checkout       : SUCCESS
                GitLeaks Secret Scan  : PASSED
                Checkov IaC Scan      : PASSED
                Terraform Format      : PASSED
                Terraform Policy Gate : PASSED
                Python Environment    : SUCCESS
                Application/Policy Tests: SUCCESS
                Current Source SAST   : COMPLETED
                Current Source SCA    : PASSED
                Source SBOM           : GENERATED
                Release Image SBOM    : GENERATED
                Release Evidence      : VERIFIED
                Image Build/Selection : SUCCESS
                Trivy Image Scan      : PASSED
                Trivy Image Gate      : PASSED
                Terraform Plan        : COMPLETED (NO APPLY)
                Staging Deployment    : SUCCESS
                OWASP ZAP DAST        : COMPLETED
                DAST Security Gate    : PASSED
                Deployment Approval  : PASSED
                Pre-Deployment Backup: PASSED
                Pre-Apply Verification: PASSED
                Terraform Deployment  : SUCCESS
                Runtime Verification  : PASSED
                ZAP Reports           : GENERATED
                ==========================================
            '''
        }

        failure {
            echo '''
                ==========================================
                  DEVSECOPS PIPELINE FAILED
                ==========================================
                  Check Jenkins Console Output for details.
                ==========================================
            '''
        }
    }
}
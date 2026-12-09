// Reusable Jenkins Shared Library step (`vars/agentSonarScan.groovy`).
// Usage in any AI Agent repository's Jenkinsfile:
//   @Library('agent-sonar-lib') _
//   agentSonarScan(config: 'agent-sonar.yaml', serverUrl: 'http://agent-sonar:8080', abortPipeline: true)

def call(Map cfg = [:]) {
    String configPath = cfg.get('config', 'agent-sonar.yaml')
    String profile = cfg.get('profile', 'standard')
    String mode = cfg.get('mode', 'live')
    String serverUrl = cfg.get('serverUrl', env.AGENT_SONAR_URL ?: '')
    String outputDir = cfg.get('outputDir', 'reports')
    boolean abortPipeline = cfg.get('abortPipeline', true)
    String scanIdFile = "${outputDir}/scan_id.txt"

    sh """
        mkdir -p "${outputDir}"
        agent-sonar scan \
            --config "${configPath}" \
            --profile "${profile}" \
            --mode "${mode}" \
            --branch "${env.GIT_BRANCH ?: 'main'}" \
            --commit "${env.GIT_COMMIT ?: 'local'}" \
            --build-id "${env.BUILD_NUMBER ?: '0'}" \
            --output-dir "${outputDir}" \
            ${serverUrl ? "--upload-url '${serverUrl}'" : ""} \
            --scan-id-file "${scanIdFile}" \
            ${abortPipeline && !serverUrl ? "--fail-on-gate" : "--no-fail-on-gate"}
    """

    junit allowEmptyResults: true, testResults: "${outputDir}/agent-sonar-junit.xml"
    archiveArtifacts artifacts: "${outputDir}/agent-sonar*.*", allowEmptyArchive: true

    if (serverUrl && abortPipeline) {
        sh """
            SCAN_ID=\$(cat "${scanIdFile}")
            agent-sonar wait-gate --server-url "${serverUrl}" --scan-id "\${SCAN_ID}" --timeout 120
        """
    }
}

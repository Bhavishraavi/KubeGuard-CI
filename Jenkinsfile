pipeline {
  agent any

  stages {
    stage('Install Dependencies') {
      steps {
        sh 'python3 -m pip install -r requirements.txt && python3 -m pip install --no-deps -e .'
      }
    }

    stage('Unit & Integration Tests') {
      steps {
        sh 'pytest'
      }
    }

    stage('KubeGuard Release Gate') {
      steps {
        sh 'kubeguard scan --path examples/hardened_cluster --sarif-out reports/hardened.sarif --json-out reports/hardened_gate.json'
      }
    }
  }

  post {
    always {
      archiveArtifacts artifacts: 'reports/*.json,reports/*.sarif', allowEmptyArchive: true
    }
  }
}

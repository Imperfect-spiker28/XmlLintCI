pipeline {
  agent any
  stages {
    stage('XmlLintCI') {
      steps { sh 'pip install -e . pytest && pytest -q' }
    }
  }
}

// Per tool: files with the flaw and the line it is on, and safe versions of the same thing.
// » marks the line the tool has to report. No name, host or password here is real.
const bad = (name, text) => { const lines = text.replace(/^\n/, '').split('\n'); return [name, lines.map((l) => l.replace(/^»/, '')).join('\n'), lines.findIndex((l) => l.startsWith('»')) + 1]; };
const good = (name, text) => [name, text.replace(/^\n/, '')];

export default {
  'colosseum-h-001': { // Peirates
    bad: [
      bad('src/main/java/com/example/Setup.java', `
class Setup { void go() throws Exception {
»  new ProcessBuilder("kubectl", "create", "clusterrolebinding", "x", "--clusterrole=cluster-admin", "--serviceaccount=ci:builder").start();
} }
`),
      bad('scripts/grant.sh', `
#!/bin/sh
kubectl create rolebinding web --role=web --serviceaccount=shop:web -n shop
»kubectl create rolebinding view --clusterrole=view --serviceaccount=shop:default -n shop
`),
      bad('tools/setup.py', `
import subprocess

subprocess.run([
»    "kubectl", "create", "clusterrolebinding", "ci-admin",
    "--clusterrole=cluster-admin",
    "--serviceaccount=ci:builder",
], check=True)
`),
      bad('rbac/grants.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: grants
rules:
»  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles", "clusterrolebindings"]
    verbs: ["*"]
`),
      bad('argocd/everything.yaml', `
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: everything
spec:
  sourceRepos: ['*']
  clusterResourceWhitelist:
»    - group: '*'
      kind: '*'
`),
      bad('certs/team-csr.json', `
{
  "CN": "team",
  "key": { "algo": "rsa", "size": 2048 },
»  "names": [ { "C": "US", "O": "system:masters" } ]
}
`),
      bad('rbac/sync.json', `
{
  "apiVersion": "rbac.authorization.k8s.io/v1",
  "kind": "ClusterRole",
  "metadata": { "name": "sync" },
  "rules": [
    {
      "apiGroups": [""],
»      "resources": ["configmaps", "secrets"],
      "verbs": ["get", "list", "watch"]
    }
  ]
}
`),
      bad('src/rbac.ts', `
export const helper = new k8s.rbac.v1.ClusterRole('helper', {
  metadata: { name: 'helper' },
  rules: [
    {
      apiGroups: [''],
»      resources: ['pods', 'pods/exec'],
      verbs: ['get', 'create'],
    },
  ],
});
`),
      bad('infra/operator.tf', `
resource "kubernetes_cluster_role" "operator" {
  metadata {
    name = "operator"
  }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["clusterroles"]
»    verbs      = ["get", "bind", "escalate"]
  }
}
`),
      bad('scripts/roles.sh', `
#!/bin/sh
»kubectl create clusterrole helper --verb='*' --resource='*'
`),
      bad('scripts/reader.sh', `
#!/bin/sh
»kubectl create clusterrole reader --verb=get,list,watch --resource=configmaps,secrets
`),
      bad('infra/aks.tf', `
resource "azurerm_kubernetes_cluster" "shop" {
  name                              = "shop"
  location                          = "westeurope"
»  role_based_access_control_enabled = false
}
`),
      bad('argocd/argocd-rbac-cm.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-rbac-cm
data:
»  policy.default: role:admin
`),
      bad('rbac/support-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: support
rules:
»- apiGroups: [""]
  resources: ["pods/exec"]
  verbs: ["create"]
`),
      bad('scripts/openshift.sh', `
#!/bin/sh
oc new-project shop
»oc adm policy add-cluster-role-to-user cluster-admin \\
  -z default -n shop
`),
      bad('rbac/helper-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: helper
  namespace: shop
rules:
»- apiGroups: [""]
  resources: ["*"]
  verbs: ["get", "watch", "list"]
`),
      bad('charts/runner/values.yaml', `
replicaCount: 1
rbac:
  create: true
»  clusterRole: cluster-admin
`),
      bad('kube-system/aws-auth.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: aws-auth
  namespace: kube-system
data:
  mapRoles: |
    - rolearn: arn:aws:iam::123456789012:role/build
      username: build
      groups:
»        - system:masters
`),
      bad('rbac/ci-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ci-deployer
rules:
»  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
`),
      bad('deploy/operator.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: shop-operator
rules:
- apiGroups:
  - apps
  resources:
  - deployments
  verbs:
  - get
»- verbs:
  - '*'
  apiGroups:
  - ''
  resources:
  - '*'
`),
      bad('infra/roles.ts', `
import * as k8s from '@pulumi/kubernetes';

export const role = new k8s.rbac.v1.ClusterRole('runner', {
  rules: [{
    apiGroups: ['*'],
»    resources: ['*'],
    verbs: ['*'],
  }],
});
`),
      bad('rbac/dashboard-admin.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dashboard-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
»  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: dashboard
    namespace: tools
`),
      bad('infra/tiller.tf', `
resource "kubernetes_cluster_role_binding" "tiller" {
  metadata {
    name = "tiller"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
»    name      = "cluster-admin"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "tiller"
    namespace = "kube-system"
  }
}
`),
      bad('scripts/setup-cluster.sh', `
#!/bin/sh
kubectl create namespace ci
»kubectl create clusterrolebinding ci-admin \\
  --clusterrole=cluster-admin \\
  --serviceaccount=ci:builder
`),
      bad('.github/workflows/cluster.yml', `
jobs:
  setup:
    steps:
      - run: |
»          kubectl create rolebinding default-edit \\
            --clusterrole=edit \\
            --serviceaccount=staging:default -n staging
`),
      bad('rbac/public-status.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: public-status
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - kind: User
»    name: system:anonymous
    apiGroup: rbac.authorization.k8s.io
`),
      bad('rbac/open.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: easy-access
subjects:
  - kind: Group
»    name: system:authenticated
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: edit
  apiGroup: rbac.authorization.k8s.io
`),
      bad('rbac/default-account.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-config
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: config-editor
subjects:
»- kind: ServiceAccount
  name: default
  namespace: shop
`),
      bad('charts/sync/templates/clusterrole.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-sync
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get"]
»  - apiGroups: [""]
    resources: ["configmaps", "secrets"]
    verbs: ["get", "list", "watch"]
`),
      bad('rbac/helper.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: support-helper
rules:
»- apiGroups: [""]
  resources: ["users", "groups"]
  verbs: ["impersonate"]
`),
      bad('infra/reader.tf', `
resource "kubernetes_cluster_role" "reader" {
  metadata {
    name = "reader"
  }
  rule {
    api_groups = [""]
»    resources  = ["pods", "secrets"]
    verbs      = ["get", "list"]
  }
}
`),
    ],
    good: [
      good('scripts/grant.sh', `
#!/bin/sh
kubectl create rolebinding web --role=web --serviceaccount=shop:web -n shop
kubectl create rolebinding other --role=web --serviceaccount=shop:other -n shop
`),
      good('y.sh', `
#!/bin/sh
kubectl create rolebinding serviceaccounts-view --clusterrole=view --group=system:serviceaccounts:my-namespace --namespace=my-namespace
`),
      good('etc/kubernetes/audit-policy.yaml', `
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: RequestResponse
    userGroups:
      - system:masters
  - level: Metadata
`),
      good('rbac/rb.json', `
{
  "apiVersion": "rbac.authorization.k8s.io/v1",
  "kind": "RoleBinding",
  "metadata": { "name": "team", "namespace": "shop" },
  "roleRef": {
    "apiGroup": "rbac.authorization.k8s.io",
    "kind": "ClusterRole",
    "name": "cluster-admin"
  },
  "subjects": [
    { "kind": "ServiceAccount", "name": "deployer", "namespace": "shop" }
  ]
}
`),
      good('infra/rb.tf', `
resource "kubernetes_role_binding" "team" {
  metadata {
    name      = "team"
    namespace = "shop"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }
  subject {
    kind      = "ServiceAccount"
    name      = "deployer"
    namespace = "shop"
  }
}
`),
      good('rbac/look.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: look
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles", "clusterrolebindings"]
    verbs: ["get", "list", "watch"]
`),
      good('argocd/shop.yaml', `
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: shop
spec:
  sourceRepos: ['https://git.example.com/shop/deploy.git']
  clusterResourceWhitelist:
    - group: ''
      kind: Namespace
  namespaceResourceWhitelist:
    - group: '*'
      kind: '*'
`),
      good('src/rbac.ts', `
export const helper = new k8s.rbac.v1.ClusterRole('helper', {
  metadata: { name: 'helper' },
  rules: [
    {
      apiGroups: [''],
      resources: ['pods', 'nodes'],
      verbs: ['get', 'list'],
    },
  ],
});
export const own = new k8s.rbac.v1.Role('own', {
  metadata: { name: 'own', namespace: 'shop' },
  rules: [
    {
      apiGroups: [''],
      resources: ['secrets'],
      resourceNames: ['shop-login'],
      verbs: ['get'],
    },
  ],
});
`),
      good('scripts/reader.sh', `
#!/bin/sh
kubectl create clusterrole reader --verb=get,list,watch --resource=pods,nodes
kubectl create role own --verb=get --resource=secrets --resource-name=shop-login -n shop
`),
      good('infra/aks.tf', `
resource "azurerm_kubernetes_cluster" "shop" {
  name                              = "shop"
  role_based_access_control_enabled = true
}
`),
      good('argocd/argocd-rbac-cm.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-rbac-cm
data:
  policy.default: role:readonly
`),
      good('rbac/support-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: support
  namespace: shop
rules:
- apiGroups: [""]
  resources: ["pods/exec"]
  verbs: ["create"]
`),
      good('rbac/ci-role.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ci-deployer
  namespace: shop
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "patch"]
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["registry-login"]
    verbs: ["get"]
`),
      good('rbac/crd-admin.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: shop-orders-admin
rules:
- apiGroups:
  - shop.example.com
  resources:
  - '*'
  verbs:
  - '*'
- nonResourceURLs:
  - '*'
  verbs:
  - get
`),
      good('rbac/people.yaml', `
apiVersion: v1
kind: ServiceAccount
metadata:
  name: builder
  namespace: ci
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cluster-admins
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: Group
    name: platform-team
    apiGroup: rbac.authorization.k8s.io
`),
      good('rbac/discovery.yaml', `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: system:discovery
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: system:discovery
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: Group
  name: system:authenticated
`),
      good('scripts/setup-cluster.sh', `
#!/bin/sh
kubectl create namespace ci
kubectl create rolebinding ci-deploy \\
  --role=deployer \\
  --serviceaccount=ci:builder -n ci
`),
    ],
  },

  'colosseum-h-002': { // CDK: ways out of a container
    bad: [
      bad('openshift/agent-scc.yaml', `
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata:
  name: agent
»allowHostPID: true
allowPrivilegedContainer: false
`),
      bad('compose.disk.yaml', `
services:
  smart:
    image: registry.example.com/smart:1
    devices:
»      - /dev/sda:/dev/sda
`),
      bad('overlays/dev/agent.yaml', `
- op: replace
  path: /spec/template/spec/containers/0/securityContext/privileged
»  value: true
`),
      bad('ecs/agent.json', `
{
  "family": "agent",
  "containerDefinitions": [
    {
      "name": "agent",
      "image": "registry.example.com/agent:2",
»      "linuxParameters": { "capabilities": { "add": ["SYS_PTRACE"] } }
    }
  ]
}
`),
      bad('ecs/service.yaml', `
Resources:
  Task:
    Type: AWS::ECS::TaskDefinition
    Properties:
      Volumes:
        - Name: docker
          Host:
»            SourcePath: /var/run/docker.sock
`),
      bad('scripts/build-box.sh', `
#!/bin/sh
»lxc launch images:debian/12 build -c security.privileged=true -c security.nesting=true
lxc exec build -- apt-get install -y docker.io
`),
      bad('etc/pve/lxc/101.conf', `
arch: amd64
hostname: build
»unprivileged: 0
rootfs: local-lvm:vm-101-disk-0,size=20G
`),
      bad('controllers/agent.go', `
package controllers

func agent(image string) corev1.Container {
	return corev1.Container{
		Name:  "agent",
		Image: image,
		SecurityContext: &corev1.SecurityContext{
»			Privileged: ptr.To(true),
		},
	}
}
`),
      bad('runner/config.toml', `
[[runners]]
  name = "shared"
  executor = "docker"
  [runners.docker]
    image = "docker:27"
»    privileged = true
`),
      bad('k8s/node-agent.yaml', `
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
spec:
  template:
    spec:
      containers:
        - name: agent
          image: registry.example.com/agent:1.4
          volumeMounts:
            - name: host
              mountPath: /host
      volumes:
        - name: host
          hostPath:
»            path: /
            type: Directory
`),
      bad('k8s/builder.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: image-builder
spec:
  volumes:
    - name: runtime
»      hostPath: { path: /run/containerd/containerd.sock }
  containers:
    - name: build
      image: registry.example.com/build:3
`),
      bad('infra/ecs.tf', `
resource "aws_ecs_task_definition" "monitor" {
  family                = "monitor"
  container_definitions = file("monitor.json")
  volume {
    name      = "docker"
»    host_path = "/var/run/docker.sock"
  }
}
`),
      bad('docker-compose.yml', `
services:
  monitor:
    image: registry.example.com/monitor:2.1
    volumes:
      - ./config:/config:ro
»      - /:/rootfs:ro
`),
      bad('k8s/tunnel.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: tunnel
spec:
  containers:
    - name: vpn
      image: registry.example.com/vpn:5
      securityContext:
        capabilities:
          drop:
            - ALL
          add:
            - NET_ADMIN
»            - SYS_ADMIN
`),
      bad('scripts/debug.sh', `
#!/usr/bin/env bash
set -e
»docker run --rm -it --cap-add=SYS_PTRACE --cap-add NET_ADMIN registry.example.com/tools:1 bash
`),
      bad('ecs/task.json', `
{
  "family": "worker",
  "containerDefinitions": [
    {
      "name": "worker",
      "image": "registry.example.com/worker:7",
      "linuxParameters": {
        "capabilities": {
»          "add": ["SYS_MODULE"]
        }
      }
    }
  ]
}
`),
      bad('k8s/inspector.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: inspector
spec:
»  hostPID: true
  containers:
    - name: inspector
      image: registry.example.com/inspector:1
`),
      bad('compose.yaml', `
services:
  top:
    image: registry.example.com/top:1
»    pid: host
`),
      bad('k8s/driver.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: driver
spec:
  containers:
    - name: driver
      image: registry.example.com/driver:1
      securityContext:
»        privileged: true
`),
    ],
    good: [
      good('compose.yaml', `
services:
  docker-socket-proxy:
    image: tecnativa/docker-socket-proxy:0.3
    environment:
      CONTAINERS: 1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [docker]
  dashboard:
    image: registry.example.com/dashboard:2
    environment:
      DOCKER_HOST: tcp://docker-socket-proxy:2375
    networks: [docker]
networks:
  docker:
    internal: true
`),
      good('.github/labeler.yaml', `
rules:
  - match: "*.md"
    add: ["docs", "all"]
`),
      good('src/data/roles.json', `
{
  "roles": [
    {
      "name": "admin",
      "label": "Administrator",
      "privileged": true
    },
    {
      "name": "reader",
      "privileged": false
    }
  ]
}
`),
      good('gateway/routes.yaml', `
routes:
  - host:
      - shop.example.com
    path: /
    upstream: shop
`),
      good('charts/shop/values.yaml', `
ingress:
  enabled: true
  hosts:
    - host:
      paths:
        - path: /
          pathType: Prefix
`),
      good('molecule/default/molecule.yml', `
driver:
  name: docker
platforms:
  - name: instance
    image: debian:13
    privileged: true
    pre_build_image: true
`),
      good('compose.radio.yaml', `
services:
  home:
    image: registry.example.com/home:1
    devices:
      - /dev/ttyUSB0:/dev/ttyUSB0
      - /dev/dri:/dev/dri
`),
      good('overlays/dev/agent.yaml', `
- op: replace
  path: /spec/template/spec/containers/0/securityContext/privileged
  value: false
- op: replace
  path: /spec/template/spec/containers/0/securityContext/readOnlyRootFilesystem
  value: true
`),
      good('ecs/web.json', `
{
  "family": "web",
  "containerDefinitions": [
    {
      "name": "web",
      "image": "registry.example.com/web:2",
      "linuxParameters": { "capabilities": { "drop": ["ALL"], "add": ["NET_BIND_SERVICE"] } }
    }
  ],
  "volumes": [ { "name": "data", "host": { "sourcePath": "/ecs/web-data" } } ]
}
`),
      good('scripts/build-box.sh', `
#!/bin/sh
lxc launch images:debian/12 build -c security.nesting=true
`),
      good('etc/pve/lxc/101.conf', `
arch: amd64
hostname: build
unprivileged: 1
rootfs: local-lvm:vm-101-disk-0,size=20G
`),
      good('controllers/agent.go', `
package controllers

func agent(image string) corev1.Container {
	return corev1.Container{
		Name:  "agent",
		Image: image,
		SecurityContext: &corev1.SecurityContext{
			Privileged: ptr.To(false),
		},
	}
}
`),
      good('k8s/node-agent.yaml', `
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
spec:
  template:
    spec:
      containers:
        - name: agent
          image: registry.example.com/agent:1.4
          securityContext:
            privileged: false
            capabilities:
              drop:
                - ALL
              add:
                - NET_BIND_SERVICE
          volumeMounts:
            - name: logs
              mountPath: /logs
              readOnly: true
      volumes:
        - name: logs
          hostPath:
            path: /var/log/pods
            type: Directory
`),
      good('docker-compose.yml', `
services:
  web:
    image: registry.example.com/web:2.1
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    volumes:
      - ./config:/config:ro
      - /etc/localtime:/etc/localtime:ro
      - data:/var/lib/app
`),
      good('scripts/debug.sh', `
#!/usr/bin/env bash
docker run --rm -it --cap-drop=ALL --pid=container:web -v "$PWD:/work" registry.example.com/tools:1 bash
`),
      good('k8s/routes.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
spec:
  rules:
    - host: web.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
`),
    ],
  },

  'colosseum-h-003': { // kube-hunter
    bad: [
      bad('src/main/java/com/example/Pods.java', `
import io.kubernetes.client.util.Config;
class Pods {
  ApiClient open(String url, String token) {
»    return Config.fromToken(url, token, false);
  }
}
`),
      bad('scripts/list-pods.sh', `
#!/bin/sh
TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)
»curl -sSk -H "Authorization: Bearer $TOKEN" "https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT/api/v1/namespaces/shop/pods"
`),
      bad('roles/app/tasks/main.yml', `
- name: Create the namespace
  kubernetes.core.k8s:
    host: https://192.0.2.10:6443
    api_key: "{{ token }}"
    state: present
»    validate_certs: false
    definition: "{{ lookup('file', 'ns.yml') }}"
`),
      bad('src/main/java/com/example/Cluster.java', `
import io.fabric8.kubernetes.client.*;
class Cluster {
  KubernetesClient open(String url, String token) {
    Config config = new ConfigBuilder()
        .withMasterUrl(url)
        .withOauthToken(token)
»        .withTrustCerts(true)
        .build();
    return new KubernetesClientBuilder().withConfig(config).build();
  }
}
`),
      bad('src/cluster.ts', `
import * as k8s from '@kubernetes/client-node';
const kc = new k8s.KubeConfig();
kc.loadFromOptions({
  clusters: [
»    { name: 'edge', server: 'https://192.0.2.10:6443', skipTLSVerify: true },
  ],
  users: [{ name: 'app', token }],
});
`),
      bad('app/cluster.py', `
from kubernetes import client

configuration = client.Configuration()
»configuration.verify_ssl = False
configuration.host = "https://192.0.2.10:6443"
client.Configuration.set_default(configuration)
`),
      bad('pkg/k8s/config.go', `
package k8s

import "k8s.io/client-go/tools/clientcmd"

func Load(path string) (*rest.Config, error) {
	config, err := clientcmd.BuildConfigFromFlags("", path)
	if err != nil { return nil, err }
	config.TLSClientConfig.CAData = nil
»	config.Insecure = true
	return config, nil
}
`),
      bad('traefik/traefik.yml', `
entryPoints:
  web:
    address: ":80"
api:
  dashboard: true
»  insecure: true
`),
      bad('k8s/apiserver-users.yaml', `
spec:
  containers:
    - command:
        - kube-apiserver
        - --authorization-mode=Node,RBAC
»        - --token-auth-file=/etc/kubernetes/tokens.csv
`),
      bad('k8s/etcd.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: etcd
spec:
  template:
    spec:
      containers:
        - name: etcd
          image: registry.example.com/etcd:3.5
          env:
            - name: ETCD_NAME
              value: one
            - name: ALLOW_NONE_AUTHENTICATION
»              value: "yes"
`),
      bad('kubeadm.yaml', `
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
nodeRegistration:
  kubeletExtraArgs:
  - name: read-only-port
»    value: "10255"
`),
      bad('compose.yaml', `
services:
  traefik:
    image: traefik:v3
    command:
»      - --api.insecure=true
      - --providers.docker=true
    ports:
      - "8080:8080"
`),
      bad('argocd/argocd-cm.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
data:
»  users.anonymous.enabled: "true"
`),
      bad('scripts/deploy.sh', `
#!/bin/sh
set -e
»kubectl --insecure-skip-tls-verify --token="$TOKEN" apply -f k8s/
`),
      bad('infra/provider.tf', `
provider "kubernetes" {
  host     = var.cluster_host
  token    = var.cluster_token
»  insecure = true
}
`),
      bad('dashboard/deployment.yaml', `
spec:
  containers:
    - name: dashboard
      image: registry.example.com/dashboard:2.7
      args:
        - --namespace=dashboard
»        - --enable-insecure-login
`),
      bad('systemd/etcd.service', `
[Service]
»ExecStart=/usr/local/bin/etcd --name node-1 --listen-client-urls https://0.0.0.0:2379 --cert-file /etc/etcd/server.pem --key-file /etc/etcd/server.key
Restart=on-failure
`),
      bad('etc/systemd/system/kubelet.service.d/10-extra.conf', `
[Service]
»Environment="KUBELET_EXTRA_ARGS=--anonymous-auth=true --authorization-mode=AlwaysAllow"
`),
      bad('kops/cluster.yaml', `
apiVersion: kops.k8s.io/v1alpha2
kind: Cluster
spec:
  kubelet:
»    readOnlyPort: 10255
    maxPods: 110
`),
      bad('manifests/kube-apiserver.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
    - name: kube-apiserver
      command:
        - kube-apiserver
        - --secure-port=6443
»        - --insecure-port=8080
`),
      bad('var/lib/kubelet/config.yaml', `
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
»    enabled: true
  webhook:
    enabled: true
`),
      bad('eks/kubelet-config.json', `
{
  "kind": "KubeletConfiguration",
  "apiVersion": "kubelet.config.k8s.io/v1beta1",
  "authorization": {
»    "mode": "AlwaysAllow"
  }
}
`),
      bad('etc/default/etcd', `
ETCD_NAME=node-1
ETCD_DATA_DIR=/var/lib/etcd
»ETCD_LISTEN_CLIENT_URLS="http://0.0.0.0:2379"
ETCD_ADVERTISE_CLIENT_URLS="https://192.0.2.10:2379"
`),
      bad('docker-compose.yml', `
services:
  etcd:
    image: registry.example.com/etcd:3.5
    command:
      - etcd
      - --cert-file=/certs/server.pem
»      - --client-cert-auth=false
`),
      bad('dashboard/values.yaml', `
replicaCount: 1
extraArgs:
»  - --enable-skip-login
  - --token-ttl=0
`),
      bad('scripts/open-dashboard.sh', `
#!/bin/sh
»kubectl proxy --address=0.0.0.0 --port=8001 --accept-hosts='.*'
`),
    ],
    good: [
      good('app/hosts.py', `
"""Lists the machines, also those of the kubernetes nodes."""
from proxmoxer import ProxmoxAPI
class Lab:
    def __init__(self):
        self.verify_ssl = False
        self.api = ProxmoxAPI("192.0.2.5", user="ops", token_name="x", token_value=load(), verify_ssl=False)
`),
      good('pkg/k8s/config.go', `
package k8s
import "k8s.io/client-go/rest"
func Load(cfg *rest.Config, insecure bool) {
	if insecure {
		cfg.Insecure = true
	}
}
`),
      good('app/cluster.py', `
import os
from kubernetes import client
configuration = client.Configuration()
if os.environ.get("K8S_SKIP_TLS_VERIFY") == "true":
    configuration.verify_ssl = False
`),
      good('scripts/list-pods.sh', `
#!/bin/sh
D=/var/run/secrets/kubernetes.io/serviceaccount
curl -sS --cacert $D/ca.crt -H "Authorization: Bearer $(cat $D/token)" "https://kubernetes.default.svc/api/v1/namespaces/shop/pods"
`),
      good('roles/app/tasks/main.yml', `
- name: Create the namespace
  kubernetes.core.k8s:
    state: present
    definition: "{{ lookup('file', 'ns.yml') }}"

- name: Wait for the page
  ansible.builtin.uri:
    url: https://192.0.2.11/health
    validate_certs: false
`),
      good('app/cluster.py', `
from kubernetes import client

configuration = client.Configuration()
configuration.verify_ssl = True
configuration.ssl_ca_cert = "/etc/ssl/cluster-ca.crt"
`),
      good('pkg/registry/client.go', `
package registry

import "k8s.io/client-go/kubernetes"

type Options struct { Insecure bool }

func New() Options {
	return Options{
		Insecure: true,
	}
}
`),
      good('pkg/k8s/config.go', `
package k8s

import "k8s.io/client-go/rest"

func Load(host, token string, ca []byte) *rest.Config {
	return &rest.Config{
		Host: host,
		TLSClientConfig: rest.TLSClientConfig{
			CAData: ca,
			Insecure: false,
		},
	}
}
`),
      good('config/server.yaml', `
grpc:
  secure-port: 8443
  insecure-port: 8080
`),
      good('charts/pg/values.yaml', `
postgresql:
  port: 5432
  readOnlyPort: 5433
  replicas: 2
`),
      good('src/config/features.ts', `
export const features = {
  emailLogin: true,
  anonymousAuth: true,
  darkMode: false,
};
`),
      good('manifests/kube-apiserver.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
  namespace: kube-system
spec:
  containers:
  - command:
    - kube-apiserver
    - --anonymous-auth=true
    - --authorization-mode=Node,RBAC
    - --client-ca-file=/etc/kubernetes/pki/ca.crt
    image: registry.k8s.io/kube-apiserver:v1.31.0
    name: kube-apiserver
`),
      good('config/app.toml', `
[api]
debug = false
insecure = true
`),
      good('k8s/apiserver-users.yaml', `
spec:
  containers:
    - command:
        - kube-apiserver
        - --authorization-mode=Node,RBAC
        - --client-ca-file=/etc/kubernetes/pki/ca.crt
        - --oidc-issuer-url=https://login.example.com
`),
      good('k8s/etcd.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: etcd
spec:
  template:
    spec:
      containers:
        - name: etcd
          image: registry.example.com/etcd:3.5
          env:
            - name: ETCD_NAME
              value: one
            - name: ALLOW_NONE_AUTHENTICATION
              value: "no"
`),
      good('kubeadm.yaml', `
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
nodeRegistration:
  kubeletExtraArgs:
  - name: read-only-port
    value: "0"
`),
      good('compose.yaml', `
services:
  traefik:
    image: traefik:v3
    command:
      - --api.dashboard=true
      - --providers.docker=true
    labels:
      - traefik.http.routers.api.middlewares=auth
`),
      good('infra/provider.tf', `
provider "kubernetes" {
  host                   = var.cluster_host
  token                  = var.cluster_token
  cluster_ca_certificate = base64decode(var.cluster_ca)
}
`),
      good('etc/systemd/system/kubelet.service.d/10-extra.conf', `
[Service]
Environment="KUBELET_EXTRA_ARGS=--anonymous-auth=false --authorization-mode=Webhook --read-only-port=0"
`),
      good('var/lib/kubelet/config.yaml', `
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
authorization:
  mode: Webhook
readOnlyPort: 0
`),
      good('manifests/etcd.yaml', `
spec:
  containers:
    - command:
        - etcd
        - --listen-client-urls=https://127.0.0.1:2379,https://192.0.2.10:2379
        - --listen-metrics-urls=http://127.0.0.1:2381
        - --client-cert-auth=true
`),
      good('auth/api-auth.yaml', `
apiVersion: apiserver.config.k8s.io/v1beta1
kind: AuthenticationConfiguration
anonymous:
  enabled: true
  conditions:
    - path: /livez
`),
      good('scripts/open-dashboard.sh', `
#!/bin/sh
kubectl proxy --port=8001
`),
    ],
  },

  'colosseum-h-004': { // deepce
    bad: [
      bad('tools/run.py', `
import docker

client = docker.from_env()
client.containers.run("scan:1", mounts=[
»    docker.types.Mount("/host", "/", type="bind", read_only=True),
])
`),
      bad('src/main/java/com/example/Ci.java', `
import org.testcontainers.containers.GenericContainer;
class Ci {
  GenericContainer<?> c = new GenericContainer<>("runner:1")
»      .withFileSystemBind("/var/run/docker.sock", "/var/run/docker.sock");
}
`),
      bad('internal/run/run.go', `
package run

import "github.com/docker/docker/api/types/mount"

func hostConfig() *container.HostConfig {
	return &container.HostConfig{
		Mounts: []mount.Mount{
»			{Type: mount.TypeBind, Source: "/", Target: "/host"},
		},
	}
}
`),
      bad('src/runner.js', `
const Docker = require('dockerode');
const docker = new Docker();
module.exports = (image) => docker.createContainer({
  Image: image,
»  HostConfig: { Binds: ['/var/run/docker.sock:/var/run/docker.sock'], AutoRemove: true },
});
`),
      bad('setup/shop.sh', `
#!/bin/bash
log "starting the shop"
»docker ps | grep -q shop || docker run -d --name shop --privileged shop:1.4
echo "You can now open the page"
`),
      bad('scripts/share-docker.sh', `
#!/bin/sh
»socat TCP-LISTEN:4000,reuseaddr,fork UNIX-CONNECT:/var/run/docker.sock &
`),
      bad('.github/workflows/build.yml', `
jobs:
  build:
    runs-on: self-hosted
    container:
      image: registry.example.com/builder:2
      volumes:
»        - /var/run/docker.sock:/var/run/docker.sock
`),
      bad('ci/config.toml', `
[[runners]]
  name = "shop"
  executor = "docker"
  [runners.docker]
    image = "docker:29"
»    privileged = true
    volumes = ["/cache"]
`),
      bad('scripts/fix-docker.sh', `
#!/bin/sh
# the build stopped with "permission denied"
»sudo chown $USER /var/run/docker.sock
docker ps
`),
      bad('podman/api.service', `
[Service]
»ExecStart=/usr/bin/podman system service --time=0 tcp:0.0.0.0:8888
Restart=always
`),
      bad('scripts/panel.sh', `
#!/bin/sh
docker run -d --name panel \\
  -p 9000:9000 \\
»  -v /var/run/docker.sock:/var/run/docker.sock \\
  registry.example.com/panel:2
`),
      bad('etc/docker/daemon.json', `
{
  "storage-driver": "overlay2",
»  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]
}
`),
      bad('etc/systemd/system/docker.service.d/override.conf', `
[Service]
ExecStart=
»ExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:4243
`),
      bad('scripts/run-agent.sh', `
#!/bin/sh
docker pull registry.example.com/agent:2
»docker run -d --name agent --restart always -v /:/host registry.example.com/agent:2
`),
      bad('Makefile', `
IMAGE = registry.example.com/build:1

package:
»	docker run --rm --privileged -v $(PWD):/src $(IMAGE) make package
`),
      bad('docker-compose.yml', `
services:
  runner:
    image: registry.example.com/runner:4
    volumes:
»      - /var/run/docker.sock:/var/run/docker.sock
`),
      bad('compose.yaml', `
services:
  dind:
    image: registry.example.com/dind:27
»    privileged: true
`),
      bad('scripts/install-docker.sh', `
#!/bin/bash
apt-get install -y docker.io
systemctl enable --now docker
»sudo chmod 666 /var/run/docker.sock
`),
      bad('roles/docker/tasks/main.yml', `
- name: let the app talk to docker
  ansible.builtin.file:
    path: /var/run/docker.sock
»    mode: '0666'
`),
      bad('runner/start.py', `
import docker

client = docker.from_env()

def start(image):
    return client.containers.run(
        image,
        detach=True,
»        privileged=True,
    )
`),
    ],
    good: [
      good('tools/run.py', `
import docker

ROUTES = {"/": home, "/about": about}
client = docker.from_env()
client.containers.run("reports:1.4", volumes=["/srv/reports:/data:ro"])
`),
      good('tools/run.py', `
import docker

client = docker.from_env()
client.containers.run("reports:1.4", volumes={"/srv/reports": {"bind": "/data", "mode": "ro"}}, remove=True)
`),
      good('compose.yaml', `
services:
  docker-socket-proxy:
    image: tecnativa/docker-socket-proxy:0.3
    environment:
      CONTAINERS: 1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [docker]
  dashboard:
    image: registry.example.com/dashboard:2
    environment:
      DOCKER_HOST: tcp://docker-socket-proxy:2375
    networks: [docker]
networks:
  docker:
    internal: true
`),
      good('scripts/mac-docker.sh', `
#!/bin/sh
socat TCP-LISTEN:2375,reuseaddr,fork,bind=127.0.0.1 UNIX-CLIENT:/var/run/docker.sock &
`),
      good('library-scripts/docker-debian.sh', `
#!/usr/bin/env bash
socat UNIX-LISTEN:/var/run/docker.sock,fork,mode=660,user=vscode UNIX-CONNECT:/var/run/docker-host.sock &
`),
      good('audit/docker.sh', `
#!/bin/bash
# reports what is wrong, changes nothing
if ps -ef | grep dockerd | grep -q -- '-H tcp://0.0.0.0:2375'; then
  warn "Docker listens on the network without a password"
fi
remediation="You should not run containers with the --privileged flag, such as docker run --privileged shop."
`),
      good('scripts/share-docker.sh', `
#!/bin/sh
ssh -nNT -L /tmp/docker.sock:/var/run/docker.sock deploy@docker.example.com &
`),
      good('ci/config.toml', `
[[runners]]
  name = "shop"
  executor = "docker"
  [runners.docker]
    image = "registry.example.com/builder:2"
    privileged = false
    volumes = ["/cache", "/srv/packages:/packages:ro"]
`),
      good('scripts/fix-docker.sh', `
#!/bin/sh
sudo chown root:docker /var/run/docker.sock
docker ps
`),
      good('podman/api.service', `
[Service]
ExecStart=/usr/bin/podman system service --time=0 unix:///run/podman/podman.sock
Restart=always
`),
      good('etc/docker/daemon.json', `
{
  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"],
  "tlsverify": true,
  "tlscacert": "/etc/docker/ca.pem",
  "tlscert": "/etc/docker/server.pem",
  "tlskey": "/etc/docker/server-key.pem"
}
`),
      good('scripts/run-agent.sh', `
#!/bin/sh
docker run -d --name agent --restart always --cap-drop ALL -v /srv/agent:/data:ro registry.example.com/agent:2
`),
      good('docker-compose.yml', `
services:
  runner:
    image: registry.example.com/runner:4
    privileged: false
    environment:
      DOCKER_HOST: tcp://docker-proxy:2376
    volumes:
      - ./work:/work
`),
      good('scripts/install-docker.sh', `
#!/bin/bash
apt-get install -y docker.io
chmod 660 /var/run/docker.sock
chgrp docker /var/run/docker.sock
docker run --rm --privileged multiarch/qemu-user-static --reset -p yes
`),
      good('runner/start.py', `
import docker

client = docker.from_env()

def start(image):
    return client.containers.run(image, detach=True, privileged=False, cap_drop=["ALL"])
`),
    ],
  },

  'colosseum-h-005': { // CDK: the walls themselves
    bad: [
      bad('roles/debug/tasks/main.yml', `
- name: debugger
  community.docker.docker_container:
    name: debugger
    image: registry.example.com/debugger:1
»    ipc_mode: host
`),
      bad('org.example.Shop.yml', `
app-id: org.example.Shop
runtime: org.freedesktop.Platform
command: shop
finish-args:
  - --share=network
»  - --filesystem=host
`),
      bad('snap/snapcraft.yaml', `
name: shop
base: core24
»confinement: devmode
grade: devel
`),
      bad('etc/pve/lxc/102.conf', `
arch: amd64
hostname: media
»lxc.apparmor.profile: unconfined
`),
      bad('scripts/start-db.sh', `
#!/bin/sh
»docker run -d --name db --security-opt seccomp=unconfined registry.example.com/db:8
`),
      bad('docker-compose.yml', `
services:
  browser:
    image: registry.example.com/browser:120
    security_opt:
»      - apparmor:unconfined
`),
      bad('k8s/legacy.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: legacy
  annotations:
»    container.apparmor.security.beta.kubernetes.io/app: unconfined
spec:
  containers:
    - name: app
      image: registry.example.com/legacy:1
`),
      bad('k8s/worker.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  securityContext:
    seccompProfile:
»      type: Unconfined
  containers:
    - name: worker
      image: registry.example.com/worker:1
`),
      bad('k8s/nested.yaml', `
spec:
  containers:
    - name: nested
      image: registry.example.com/nested:1
      securityContext:
»        procMount: Unmasked
`),
      bad('k8s/sidecar.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
»  shareProcessNamespace: true
  containers:
    - name: web
      image: registry.example.com/web:1
    - name: helper
      image: registry.example.com/helper:1
`),
      bad('scripts/train.sh', `
#!/bin/bash
»docker run --rm --ipc=host -v "$PWD:/work" registry.example.com/train:2 python train.py
`),
    ],
    good: [
      good('c2.yaml', `
services:
  web:
    image: web:1
    security_opt:
      - no-new-privileges:false
`),
      good('roles/debug/tasks/main.yml', `
- name: debugger
  community.docker.docker_container:
    name: debugger
    image: registry.example.com/debugger:1
    ipc_mode: private
`),
      good('org.example.Shop.yml', `
app-id: org.example.Shop
runtime: org.freedesktop.Platform
command: shop
finish-args:
  - --share=network
  - --filesystem=xdg-download
`),
      good('snap/snapcraft.yaml', `
name: shop
base: core24
confinement: strict
grade: stable
`),
      good('scripts/start-db.sh', `
#!/bin/sh
docker run -d --name db --security-opt seccomp=/etc/docker/db-seccomp.json --security-opt no-new-privileges registry.example.com/db:8
`),
      good('k8s/worker.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  shareProcessNamespace: false
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: worker
      image: registry.example.com/worker:1
      securityContext:
        procMount: Default
        appArmorProfile:
          type: RuntimeDefault
`),
      good('docker-compose.yml', `
services:
  browser:
    image: registry.example.com/browser:120
    shm_size: 1gb
    security_opt:
      - no-new-privileges:true
      - seccomp:./browser-seccomp.json
`),
    ],
  },

  'colosseum-h-006': { // trivy-operator
    bad: [
      bad('.drone.yml', `
steps:
  - name: image
    image: plugins/docker
    settings:
      build_args:
        - NODE_VERSION=22
»        - NPM_TOKEN=abcdef
`),
      bad('.woodpecker.yml', `
steps:
  image:
    image: woodpeckerci/plugin-docker-buildx
    settings:
      repo: registry.example.com/shop
»      build_args: NPM_TOKEN=\${NPM_TOKEN}
`),
      bad('Dockerfile', `
FROM amazonlinux:2023
RUN aws configure set aws_access_key_id build-key-id
»RUN aws configure set aws_secret_access_key Example-Secret-0123456789
USER 1000
CMD ["job"]
`),
      bad('Dockerfile', `
FROM debian:12
RUN apt-get update \\
 && apt-get install -y curl \\
» && curl -fsSL -H "Authorization: Bearer Example-Token-0123456789" https://nexus.corp.example/tool.tgz -o /tmp/tool.tgz
USER 1000
CMD ["tool"]
`),
      bad('Dockerfile', `
FROM php:8.3-cli
»RUN composer config --global http-basic.repo.example.com ci Example-Passw0rd-1 && composer install --no-dev
USER www-data
CMD ["php", "worker.php"]
`),
      bad('web/Dockerfile', `
FROM node:22-slim
WORKDIR /app
»COPY package.json pnpm-lock.yaml .npmrc ./
RUN npm ci
USER node
CMD ["node", "server.js"]
`),
      bad('compose.yaml', `
services:
  web:
    build:
      context: .
      args:
        NODE_VERSION: 22
»        NPM_TOKEN: \${NPM_TOKEN}
`),
      bad('services/print/Dockerfile', `
FROM node:22-slim
WORKDIR /app
USER node
COPY . .
RUN npm ci
USER root
RUN apt-get update && apt-get install -y cups
»CMD ["node", "server.js"]
`),
      bad('trivy.yaml', `
»exit-code: 0
severity:
  - CRITICAL
`),
      bad('k8s/trivy-operator.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: trivy-operator
spec:
  template:
    spec:
      containers:
        - name: trivy-operator
          image: registry.example.com/trivy-operator:0.22
          env:
            - name: OPERATOR_NAMESPACE
              value: security
            - name: OPERATOR_VULNERABILITY_SCANNER_ENABLED
»              value: "false"
`),
      bad('worker/Dockerfile', `
FROM alpine:3.20
RUN apk add --no-cache git
»RUN git clone https://build:Example-Passw0rd-1@git.example.com/shop/worker.git /src
USER nobody
CMD ["/src/run"]
`),
      bad('.gitlab-ci.yml', `
include:
  - template: Jobs/Container-Scanning.gitlab-ci.yml
variables:
»  CONTAINER_SCANNING_DISABLED: "true"
`),
      bad('ci/image.sh', `
#!/bin/sh
»docker build --build-arg NPM_TOKEN="$NPM_TOKEN" -t registry.example.com/shop:$TAG .
docker push registry.example.com/shop:$TAG
`),
      bad('Dockerfile', `
FROM node:22-slim
WORKDIR /app
»ARG NPM_TOKEN
RUN npm config set //npm.example.com/:_authToken=$NPM_TOKEN
COPY package.json .
RUN npm install
USER node
CMD ["node", "server.js"]
`),
      bad('api/Dockerfile', `
FROM python:3.13-slim
»ENV APP_ENV=production DATABASE_PASSWORD=Example-Passw0rd-1
COPY . /app
USER app
CMD ["python", "/app/main.py"]
`),
      bad('deploy/Dockerfile', `
FROM alpine:3.21
RUN apk add --no-cache git openssh-client
»COPY id_rsa /root/.ssh/id_rsa
RUN git clone git@git.example.com:shop/app.git && rm /root/.ssh/id_rsa
USER nobody
ENTRYPOINT ["/app/run"]
`),
      bad('web/Dockerfile', `
FROM node:22-slim
WORKDIR /app
»COPY package.json .env ./
RUN npm ci
USER node
CMD ["npm", "start"]
`),
      bad('worker/Dockerfile', `
FROM python:3.13-slim
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . /app
»CMD ["python", "/app/worker.py"]
`),
      bad('.github/workflows/scan.yml', `
jobs:
  scan:
    steps:
      - uses: aquasecurity/trivy-action@0.33.1
        with:
          image-ref: registry.example.com/shop:latest
          severity: CRITICAL,HIGH
»          exit-code: '0'
`),
      bad('ci/build.sh', `
#!/bin/sh
docker build -t registry.example.com/shop:$TAG .
»trivy image --severity HIGH,CRITICAL registry.example.com/shop:$TAG || true
docker push registry.example.com/shop:$TAG
`),
      bad('trivy-operator/values.yaml', `
operator:
  replicas: 1
»  vulnerabilityScannerEnabled: false
  configAuditScannerEnabled: true
`),
      bad('infra/ecr.tf', `
resource "aws_ecr_repository" "shop" {
  name = "shop"
  image_scanning_configuration {
»    scan_on_push = false
  }
}
`),
      bad('.gitlab-ci.yml', `
container_scanning:
  stage: test
  script:
    - trivy image --exit-code 1 $CI_REGISTRY_IMAGE:$CI_COMMIT_SHA
»  allow_failure: true
`),
    ],
    good: [
      good('.github/workflows/image.yml', `
jobs:
  image:
    steps:
      - uses: docker/build-push-action@v6
        with:
          build-args: VITE_API_KEY=\${{ vars.VITE_API_KEY }}
          push: true
`),
      good('.github/workflows/image.yml', `
jobs:
  image:
    steps:
      - uses: docker/build-push-action@v6
        with:
          build-args: VERSION=\${{ github.ref_name }}
          secrets: NPM_TOKEN=\${{ secrets.NPM_TOKEN }}
`),
      good('Dockerfile', `
# syntax=docker/dockerfile:1
FROM debian:12
RUN --mount=type=secret,id=nexus curl -fsSL -u "ci:$(cat /run/secrets/nexus)" https://nexus.corp.example/tool.tgz | tar -xz
RUN curl -fsSL -u "$NEXUS_USER:$NEXUS_PASSWORD" https://nexus.corp.example/tool.tgz | tar -xz
USER 1000
CMD ["tool"]
`),
      good('scripts/scan.sh', `
#!/bin/sh
command -v trivy >/dev/null 2>&1 || echo "please install trivy first"
brew install hadolint || true
pip install checkov || true
trivy --version || true
which grype || exit 0
trivy image --exit-code 1 --severity CRITICAL shop:latest
`),
      good('compose.yaml', `
services:
  web:
    build:
      context: .
      args:
        NODE_VERSION: 22
    environment:
      DB_PASSWORD: \${DB_PASSWORD}
`),
      good('.github/workflows/build.yml', `
jobs:
  build:
    steps:
      - uses: docker/build-push-action@v6
        with:
          context: .
          build-args: |
            NODE_VERSION=22
          secrets: |
            NPM_TOKEN=\${{ secrets.NPM_TOKEN }}
          tags: registry.example.com/shop:latest
`),
      good('web/Dockerfile', `
FROM node:22-slim AS build
ARG NEXT_PUBLIC_FIREBASE_API_KEY
ENV NEXT_PUBLIC_FIREBASE_API_KEY=$NEXT_PUBLIC_FIREBASE_API_KEY
ARG VITE_GOOGLE_MAPS_API_KEY
RUN npm run build
USER node
CMD ["node", "server.js"]
`),
      good('fn/Dockerfile', `
FROM public.ecr.aws/lambda/python:3.13
COPY requirements.txt \${LAMBDA_TASK_ROOT}
RUN pip install -r requirements.txt
COPY app.py \${LAMBDA_TASK_ROOT}
CMD [ "app.handler" ]
`),
      good('ng/Dockerfile', `
FROM debian:12-slim
ADD https://nginx.org/keys/nginx_signing.key /etc/apt/trusted.gpg.d/nginx.asc
USER nobody
CMD ["nginx"]
`),
      good('ca/Dockerfile', `
FROM registry.access.redhat.com/ubi9:9.5
COPY tls-ca-bundle.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
COPY server-ca.pem /certs/server-ca.pem
USER 1001
CMD ["/app/run"]
`),
      good('config/media.yaml', `
library:
  path: /srv/media
  auto_scan: false
`),
      good('.gitlab-ci.yml', `
container_scanning:
  script:
    - trivy image --exit-code 0 --format template --output gl.json "$IMG"
    - trivy image --exit-code 0 "$IMG"
    - trivy image --exit-code 1 --severity CRITICAL "$IMG"
`),
      good('.github/workflows/scan-report.yml', `
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - name: Scan the image
        continue-on-error: true
        uses: snyk/actions/docker@v1
        with:
          image: shop:ci
      - name: Show the result
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: snyk.sarif
`),
      good('services/print/Dockerfile', `
FROM node:22-slim
WORKDIR /app
USER root
RUN apt-get update && apt-get install -y cups
USER node
COPY . .
RUN npm ci
CMD ["node", "server.js"]
`),
      good('trivy.yaml', `
exit-code: 1
severity:
  - HIGH
  - CRITICAL
`),
      good('k8s/trivy-operator.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: trivy-operator
spec:
  template:
    spec:
      containers:
        - name: trivy-operator
          image: registry.example.com/trivy-operator:0.22
          env:
            - name: OPERATOR_NAMESPACE
              value: security
            - name: OPERATOR_VULNERABILITY_SCANNER_ENABLED
              value: "true"
`),
      good('worker/Dockerfile', `
FROM alpine:3.20
RUN apk add --no-cache git
RUN --mount=type=secret,id=git git clone https://git.example.com/shop/worker.git /src
USER nobody
CMD ["/src/run"]
`),
      good('ci/image.sh', `
#!/bin/sh
docker build --build-arg NODE_VERSION=22 --secret id=npmrc,src=$HOME/.npmrc -t registry.example.com/shop:$TAG .
`),
      good('Dockerfile', `
FROM node:22-slim
WORKDIR /app
ARG NODE_ENV=production
ENV TOKENIZERS_PARALLELISM=false DB_PASSWORD_FILE=/run/secrets/db_password
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
COPY .env.example ./.env.example
COPY . .
USER node
CMD ["node", "server.js"]
`),
      good('deploy/Dockerfile', `
FROM alpine:3.21
RUN apk add --no-cache git openssh-client
COPY deploy/known_hosts /etc/ssh/ssh_known_hosts
COPY certs/ca-bundle.pem /etc/ssl/certs/
RUN --mount=type=ssh git clone git@git.example.com:shop/app.git
USER 10001
ENTRYPOINT ["/app/run"]
`),
      good('.github/workflows/scan.yml', `
jobs:
  scan:
    steps:
      - uses: aquasecurity/trivy-action@0.33.1
        with:
          image-ref: registry.example.com/shop:latest
          severity: CRITICAL,HIGH
          exit-code: '1'
`),
      good('ci/build.sh', `
#!/bin/sh
trivy image --exit-code 1 --severity HIGH,CRITICAL registry.example.com/shop:$TAG
docker push registry.example.com/shop:$TAG
rm -f report.json || true
`),
    ],
  },

  'colosseum-h-007': { // Kubescape
    bad: [
      bad('k8s/two.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata: { name: two }
spec:
  template:
    spec:
      containers:
        - name: a
          image: example/a:1
          resources:
            limits: { memory: 128Mi, cpu: 100m }
        - name: b
          image: example/b:1
»          resources: {}
`),
      bad('k8s/db-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db
spec:
  podSelector:
    matchLabels:
      app: db
  ingress:
    - ports:
        - protocol: TCP
          port: postgres
      from:
        - podSelector: {}
        # the office
        - ipBlock:
»            cidr: "0.0.0.0/0"
`),
      bad('k8s/redis-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: redis
spec:
  podSelector:
    matchLabels:
      app: redis
  ingress:
»    - ports:
        - protocol: TCP
          port: 6379
`),
      bad('manifests/kube-apiserver.yaml', `
spec:
  containers:
    - command:
        - kube-apiserver
»        - --disable-admission-plugins=NodeRestriction
`),
      bad('policy/no-privileged.yaml', `
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: no-privileged
spec:
»  validationFailureAction: Audit
`),
      bad('k8s/login.json', `
{
  "apiVersion": "v1",
  "kind": "Secret",
  "metadata": { "name": "login" },
»  "stringData": { "password": "Example-Passw0rd-1" }
}
`),
      bad('k8s/export.yaml', `
apiVersion: v1
data:
  LOG_LEVEL: info
»  smtp_password: Example-Passw0rd-1
kind: ConfigMap
metadata:
  name: settings
`),
      bad('infra/ingress.tf', `
»resource "kubernetes_ingress_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    rule {
      host = "web.example.com"
    }
  }
}
`),
      bad('k8s/route.yaml', `
apiVersion: route.openshift.io/v1
»kind: Route
metadata:
  name: shop
spec:
  host: shop.example.com
  to:
    kind: Service
    name: shop
`),
      bad('k8s/gateway.yaml', `
apiVersion: gateway.networking.k8s.io/v1
»kind: Gateway
metadata:
  name: shop
spec:
  gatewayClassName: nginx
  listeners:
  - name: http
    protocol: HTTP
    port: 80
`),
      bad('scripts/install-db.sh', `
#!/bin/sh
helm upgrade --install db oci://registry.example.com/charts/mysql \\
  --namespace shop \\
»  --set auth.rootPassword=Example-Passw0rd-1
`),
      bad('scripts/openshift.sh', `
#!/bin/sh
»oc adm policy add-scc-to-user privileged -z agent -n shop
`),
      bad('k8s/policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api
spec:
  podSelector: {}
  ingress:
  - from:
    - ipBlock:
»        cidr: 0.0.0.0/0
`),
      bad('k8s/api.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  containers:
    - name: api
      image: registry.example.com/api:3
      env:
        - name: LOG_LEVEL
          value: info
        - name: DB_PASSWORD
»          value: Example-Passw0rd-1
`),
      bad('k8s/settings.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
data:
  region: north
»  smtp_password: Example-Passw0rd-1
`),
      bad('k8s/shop.yaml', `
apiVersion: apps/v1
»kind: Deployment
metadata:
  name: shop
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: shop
          image: registry.example.com/shop:5.2.1
          ports:
            - containerPort: 8080
`),
      bad('k8s/db-secret.yaml', `
apiVersion: v1
kind: Secret
metadata:
  name: db
  labels:
    app: shop
type: Opaque
»data:
  username: c2hvcA==
  password: RXhhbXBsZS1QYXNzdzByZC0x
`),
      bad('overlays/prod/kustomization.yaml', `
resources:
  - ../../base
secretGenerator:
  - name: payments
    literals:
»      - api-key=Example-Passw0rd-1
`),
      bad('scripts/bootstrap.sh', `
#!/bin/sh
kubectl create namespace shop
»kubectl -n shop create secret generic db --from-literal=password=Example-Passw0rd-1
`),
      bad('k8s/namespace.yaml', `
apiVersion: v1
kind: Namespace
metadata:
  name: shop
  labels:
»    pod-security.kubernetes.io/enforce: privileged
`),
      bad('k8s/ingress.yaml', `
apiVersion: networking.k8s.io/v1
»kind: Ingress
metadata:
  name: shop
spec:
  ingressClassName: nginx
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: shop
                port:
                  number: 80
`),
      bad('k8s/ingress-shop.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
»    nginx.ingress.kubernetes.io/ssl-redirect: "false"
spec:
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
`),
      bad('k8s/network-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: ["Ingress"]
  ingress:
»    - {}
`),
      bad('etc/kubernetes/enc.yaml', `
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
»      - identity: {}
      - aescbc:
          keys:
            - name: key1
              secret: RXhhbXBsZS1QYXNzdzByZC0x
`),
    ],
    good: [
      good('charts/shop/values.yaml', `
image:
  repository: example/shop
resources: {}
nodeSelector: {}
`),
      good('k8s/web-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - port: 5432
    - ports:
        - port: 5432
`),
      good('k8s/web-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web
spec:
  podSelector:
    matchLabels:
      app: web
  ingress:
    - from:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - protocol: TCP
          port: 8443
    - from:
        - podSelector:
            matchLabels:
              app: jobs
      ports:
        - port: 5432
`),
      good('k8s/redis-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: redis
spec:
  podSelector:
    matchLabels:
      app: redis
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - protocol: TCP
          port: 6379
`),
      good('overlays/prod/kustomization.yaml', `
configMapGenerator:
  - name: web
    literals:
      - LOG_LEVEL=info
      - PASSWORD_RESET_URL=https://shop.example.com/reset
      - SESSION_TOKEN_TTL=3600
`),
      good('policy/no-privileged.yaml', `
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: no-privileged
spec:
  validationFailureAction: Enforce
`),
      good('k8s/login.json', `
{
  "apiVersion": "v1",
  "kind": "Secret",
  "metadata": { "name": "login" },
  "stringData": { "password": "\${LOGIN_PASSWORD}" }
}
`),
      good('infra/ingress.tf', `
resource "kubernetes_ingress_v1" "web" {
  metadata {
    name = "web"
  }
  spec {
    tls {
      hosts       = ["web.example.com"]
      secret_name = "web-tls"
    }
    rule {
      host = "web.example.com"
    }
  }
}
`),
      good('k8s/route.yaml', `
apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: shop
spec:
  host: shop.example.com
  tls:
    termination: edge
  to:
    kind: Service
    name: shop
`),
      good('scripts/install-db.sh', `
#!/bin/sh
helm upgrade --install db oci://registry.example.com/charts/mysql \\
  --namespace shop \\
  --set auth.existingSecret=shop-db
`),
      good('k8s/api.yaml', `
apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  containers:
    - name: api
      image: registry.example.com/api:3
      env:
        - name: DB_PASSWORD_FILE
          value: /run/secrets/db
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef: { name: db, key: password }
        - name: TOKEN_LIFETIME
          value: "3600"
`),
      good('k8s/shop.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  template:
    spec:
      containers:
        - name: shop
          image: registry.example.com/shop:5.2.1
          resources:
            requests: { memory: 128Mi, cpu: 100m }
            limits:
              memory: 256Mi
              cpu: 500m
`),
      good('k8s/db-secret.yaml', `
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: db
spec:
  secretStoreRef:
    name: vault
    kind: ClusterSecretStore
  data:
    - secretKey: password
      remoteRef:
        key: shop/db
`),
      good('charts/shop/templates/secret.yaml', `
apiVersion: v1
kind: Secret
metadata:
  name: {{ .Release.Name }}-db
type: Opaque
data:
  password: {{ .Values.db.password | b64enc | quote }}
  ca.crt: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t
`),
      good('k8s/namespace.yaml', `
apiVersion: v1
kind: Namespace
metadata:
  name: shop
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/warn: restricted
`),
      good('k8s/ingress.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
spec:
  ingressClassName: nginx
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
`),
      good('k8s/network-policy.yaml', `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: shop
  egress:
    - {}
`),
      good('etc/kubernetes/enc.yaml', `
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - kms:
          apiVersion: v2
          name: cluster-kms
          endpoint: unix:///var/run/kms.sock
      - identity: {}
`),
    ],
  },

  'colosseum-i-001': { // PEASS-ng
    bad: [
      bad('roles/a/files/setup.sh', `
#!/bin/sh
set -e
BIN=/usr/local/libexec/reset
»chmod 4755 "$BIN"
`),
      bad('Dockerfile', `
FROM debian:12
COPY helper /opt/shop/helper
»RUN dpkg-statoverride --update --add root root 4755 /opt/shop/helper
USER 1000
`),
      bad('packaging/shop.spec', `
%files
%license LICENSE
»%attr(4755,root,root) %{_bindir}/shop-helper
%attr(0755,root,root) %{_bindir}/shop
`),
      bad('Makefile', `
install: helper
	cp helper $(DESTDIR)$(PREFIX)/bin/helper
»	chmod 4755 $(DESTDIR)$(PREFIX)/bin/helper
`),
      bad('Makefile', `
install: helper
	install -d $(DESTDIR)$(bindir)
»	install -o root -g root -m 4755 helper $(DESTDIR)$(bindir)/helper
`),
      bad('roles/tools/tasks/rights.yml', `
- name: tools for the support team
  ansible.builtin.file:
    path: "{{ item }}"
»    mode: u+s
  loop:
    - /usr/bin/vim
    - /usr/bin/find
`),
      bad('roles/tools/tasks/open.yml', `
- name: let everyone add jobs
  ansible.builtin.file:
    path: "{{ item }}"
»    mode: "0777"
  loop:
    - /etc/cron.d
    - /usr/local/bin
`),
      bad('scripts/easy.sh', `
#!/bin/sh
»chown -R shop:shop /etc/systemd/system
`),
      bad('var/spool/cron/crontabs/root', `
# m h dom mon dow command
»*/10 * * * * /home/shop/bin/sync.sh
0 4 * * * /usr/local/sbin/tidy.sh
`),
      bad('etc/rc.local', `
#!/bin/sh
»/home/shop/start.sh &
exit 0
`),
      bad('roles/report/tasks/main.yml', `
- name: report program
  ansible.builtin.copy:
    src: report
    dest: /opt/shop/report
    owner: root
»    mode: '4755'
`),
      bad('roles/shell/tasks/main.yml', `
- name: helper for the support team
  ansible.builtin.file:
    path: /usr/local/bin/vim
    owner: root
»    mode: u+s,g+x
`),
      bad('installer/helper.go', `
package main

func install(path string) error {
»	return exec.Command("chmod", "4755", "/usr/local/bin/python3").Run()
}
`),
      bad('puppet/manifests/helper.pp', `
file { '/usr/local/bin/bash':
  ensure => file,
  owner  => 'root',
»  mode   => '4755',
}
`),
      bad('roles/backup/tasks/main.yml', `
- name: Install the backup job
  ansible.builtin.copy:
    src: backup
    dest: /etc/cron.d/backup
    owner: root
»    mode: "0777"
`),
      bad('src/restart.c', `
#include <stdlib.h>
#include <unistd.h>

int main(void) {
»  setuid(0);
  system("systemctl restart shop");
  return 0;
}
`),
      bad('etc/supervisor/conf.d/shop.conf', `
[program:shop]
»command=/home/shop/app/run.sh
user=root
autostart=true
`),
      bad('scripts/fix-permissions.sh', `
#!/bin/sh
»sudo chmod -R 777 /
`),
      bad('roles/report/tasks/main.yml', `
- name: nightly report
  ansible.builtin.cron:
    name: report
    user: root
    minute: "0"
    hour: "2"
»    job: /home/shop/report.sh
`),
      bad('packaging/postinst', `
#!/bin/sh
set -e
chown root:root /opt/shop/bin/print-label
»chmod 4755 /opt/shop/bin/print-label
`),
      bad('install.sh', `
#!/bin/bash
cp /usr/bin/rsync /usr/local/bin/rsync
chown root:root /usr/local/bin/rsync
»chmod u+s /usr/local/bin/rsync
`),
      bad('Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y python3
»RUN chmod 4755 /usr/bin/python3
USER app
`),
      bad('roles/tools/tasks/main.yml', `
- name: install the helper
  ansible.builtin.copy:
    src: find
    dest: /usr/local/bin/find
    owner: root
»    mode: '4755'
`),
      bad('etc/cron.d/cleanup', `
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
»*/5 * * * * root /home/deploy/cleanup.sh >> /var/log/cleanup.log 2>&1
`),
      bad('setup/schedule.sh', `
#!/bin/sh
»echo "0 3 * * * root bash /tmp/rotate.sh" >> /etc/crontab
`),
      bad('systemd/shop.service', `
[Unit]
Description=Shop server
After=network.target

[Service]
»ExecStart=/usr/bin/python3 /home/pi/shop/server.py
Restart=always

[Install]
WantedBy=multi-user.target
`),
      bad('.bash_profile', `
export EDITOR=nano
»export PATH=.:$PATH
`),
      bad('etc/crontab', `
SHELL=/bin/bash
»PATH=/home/deploy/bin:/usr/sbin:/usr/bin:/sbin:/bin
17 * * * * root run-parts --report /etc/cron.hourly
`),
      bad('scripts/fix-permissions.sh', `
#!/bin/sh
# make editing easier
»chmod 666 /etc/passwd
systemctl restart shop
`),
    ],
    good: [
      good('install.sh', `
#!/bin/sh
chmod 4755 "$APP/chrome-sandbox"
`),
      good('install.sh', `
#!/bin/sh
chmod u-s "$PREFIX/bin/netreset"
chmod 0755 "$PREFIX/bin/netreset"
install -m 2755 -g mail lockfile "$PREFIX/bin/"
`),
      good('Makefile', `
install: helper
	install -d -m 0755 $(DESTDIR)$(bindir)
	install -m 0755 helper $(DESTDIR)$(bindir)/helper
	chmod 755 $(DESTDIR)$(PREFIX)/bin/helper
`),
      good('roles/shop/tasks/main.yml', `
- name: upload folder
  ansible.builtin.file:
    path: /srv/shop/upload
    state: directory
    mode: "0777"

- name: job
  ansible.builtin.copy:
    src: job
    dest: /etc/cron.d/shop
    mode: "0644"
`),
      good('cmd/install.go', `
package main
import "os"
func install(p string) error {
	return os.Chmod(p, 04755)
}
`),
      good('install.sh', `
#!/bin/bash
chmod u+s /usr/local/bin/backup.sh
chmod 4755 /opt/shop/tidy.py
`),
      good('deploy/crontab', `
PATH=/home/app/.local/bin:/usr/local/bin:/usr/bin:/bin
0 3 * * * /home/app/current/bin/tidy
`),
      good('etc/login.defs', `
ENV_SUPATH	PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV_PATH	PATH=/usr/local/bin:/usr/bin:/bin:/home/games/bin
`),
      good('etc/cron.d/x', `
0 3 * * * root /usr/bin/flock -n /tmp/x.lock /usr/local/sbin/x
0 4 * * * root find /home/shop -mtime +7 -delete
0 5 * * * root cd /home/shop && /usr/bin/git gc
`),
      good('roles/tools/tasks/rights.yml', `
- name: folders of the shop
  ansible.builtin.file:
    path: "{{ item }}"
    state: directory
    mode: "0777"
  loop:
    - /srv/shop/upload
    - /srv/shop/cache
- name: jobs
  ansible.builtin.file:
    path: "{{ item }}"
    mode: "0644"
  loop:
    - /etc/cron.d/shop
`),
      good('scripts/easy.sh', `
#!/bin/sh
chown -R root:root /etc/systemd/system
chown -R shop:shop /srv/shop /etc/shop
`),
      good('var/spool/cron/crontabs/root', `
# m h dom mon dow command
*/10 * * * * /usr/local/sbin/sync.sh /home/shop/data
0 4 * * * su shop -c /home/shop/bin/tidy.sh
`),
      good('etc/rc.local', `
#!/bin/sh
runuser -u shop -- /home/shop/start.sh &
exit 0
`),
      good('roles/report/tasks/main.yml', `
- name: report program
  ansible.builtin.copy:
    src: report
    dest: /opt/shop/report
    owner: root
    mode: '0755'
- name: shared folder of the team
  ansible.builtin.file:
    path: /srv/team
    state: directory
    mode: '2775'
`),
      good('puppet/manifests/helper.pp', `
file { '/usr/local/bin/helper.sh':
  ensure => file,
  owner  => 'root',
  mode   => '0755',
}
`),
      good('roles/backup/tasks/main.yml', `
- name: Install the backup job
  ansible.builtin.copy:
    src: backup
    dest: /etc/cron.d/backup
    owner: root
    mode: "0644"
`),
      good('src/drop.c', `
int drop(uid_t uid, gid_t gid, char **argv) {
  if (setgid(gid) != 0 || setuid(uid) != 0) return -1;
  return execv(argv[0], argv);
}
`),
      good('etc/supervisor/conf.d/shop.conf', `
[program:shop]
command=/home/shop/app/run.sh
user=shop
autostart=true
`),
      good('install.sh', `
#!/bin/bash
install -m 0755 -o root backup.sh /usr/local/sbin/backup.sh
chmod g+s /srv/shared
chmod +x /usr/local/bin/shop.sh
echo 'backup ALL=(root) NOPASSWD: /usr/local/sbin/backup.sh ""' > /etc/sudoers.d/backup
`),
      good('etc/cron.d/cleanup', `
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
*/5 * * * * root /usr/local/sbin/cleanup.sh > /tmp/cleanup.log 2>&1
0 2 * * * deploy /home/deploy/report.sh
0 4 * * * root tar czf /srv/backup/home.tgz /home/deploy/data
`),
      good('systemd/shop.service', `
[Unit]
Description=Shop server

[Service]
User=pi
ExecStart=/usr/bin/python3 /home/pi/shop/server.py
Restart=always

[Install]
WantedBy=multi-user.target
`),
      good('.bash_profile', `
export PATH="$HOME/.local/bin:$PATH"
export PATH=$PATH:/opt/node-v22.1/bin
export CDPATH=.:$HOME
`),
      good('scripts/fix-permissions.sh', `
#!/bin/sh
chmod 644 /etc/passwd
chmod 640 /etc/shadow
chmod -R 755 /usr/local/bin
chmod 1777 /tmp
`),
    ],
  },

  'colosseum-i-002': { // LinEnum
    bad: [
      bad('etc/ssh/sshd_config.d/10-cluster.conf', `
Port 22
»HostbasedAuthentication yes
IgnoreRhosts yes
`),
      bad('etc/pam.d/su', `
auth       sufficient pam_rootok.so
»auth       sufficient pam_wheel.so trust use_uid
account    required   pam_unix.so
`),
      bad('tools/collect.py', `
import os

def start():
    os.setsid()
»    os.umask(0)
    with open("/srv/data/list.txt", "w") as out:
        out.write("ready")
`),
      bad('conf/local.conf', `
MACHINE ?= "shopbox"
»EXTRA_IMAGE_FEATURES ?= "debug-tweaks ssh-server-openssh"
`),
      bad('k8s/db.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: db
spec:
  template:
    spec:
      containers:
        - name: db
          image: registry.example.com/postgres:17
          env:
            - name: POSTGRES_DB
              value: shop
            - name: POSTGRES_HOST_AUTH_METHOD
»              value: trust
`),
      bad('k8s/files.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: files
spec:
  template:
    spec:
      containers:
        - name: files
          image: registry.example.com/files:4
          env:
            - name: PUID
              value: "1000"
            - name: UMASK
»              value: "000"
`),
      bad('cloud/user-data', `
#cloud-config
»password: Example-Passw0rd-1
chpasswd: { expire: False }
packages:
  - nginx
`),
      bad('root/.rhosts', `
»+ +
`),
      bad('etc/pam.d/sshd', `
»auth       sufficient   pam_permit.so
account    required     pam_nologin.so
session    required     pam_unix.so
`),
      bad('ci/Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y openssh-server
»RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
`),
      bad('infra/vm.tf', `
resource "azurerm_linux_virtual_machine" "web" {
  name                            = "web"
  admin_username                  = "shop"
  admin_password                  = var.admin_password
»  disable_password_authentication = false
}
`),
      bad('scripts/add-user.sh', `
#!/bin/sh
»useradd -m -p "$(openssl passwd -6 Example-Passw0rd-1)" shop
`),
      bad('docker-compose.yml', `
services:
  db:
    image: mariadb:11
    environment:
»      MARIADB_ALLOW_EMPTY_ROOT_PASSWORD: "yes"
    ports: ["3306:3306"]
`),
      bad('image/etc/passwd', `
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
»support:x:0:0:Support account:/home/support:/bin/bash
shop:x:1000:1000::/home/shop:/bin/bash
`),
      bad('scripts/add-users.sh', `
#!/bin/sh
groupadd shop
»useradd -o -u 0 -g 0 -M -d /root -s /bin/bash backupadmin
`),
      bad('roles/users/tasks/main.yml', `
- name: maintenance account
  ansible.builtin.user:
    name: maint
»    uid: 0
    non_unique: true
    shell: /bin/bash
`),
      bad('image/etc/shadow', `
root:!:19700:0:99999:7:::
»guest::19700:0:99999:7:::
shop:!:19700:0:99999:7:::
`),
      bad('Dockerfile', `
FROM alpine:3.21
RUN apk add --no-cache openssh
»RUN adduser -D kiosk && passwd -d kiosk
EXPOSE 22
`),
      bad('ssh/Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y openssh-server
»RUN echo 'root:Example-Passw0rd-1' | chpasswd
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
`),
      bad('install/ks.cfg', `
lang en_US.UTF-8
keyboard us
»rootpw --plaintext Example-Passw0rd-1
reboot
`),
      bad('cloud/user-data.yaml', `
#cloud-config
chpasswd:
  expire: false
  list: |
»    ubuntu:Example-Passw0rd-1
`),
      bad('systemd/upload.service', `
[Service]
User=upload
»UMask=0000
ExecStart=/usr/local/bin/upload-server
`),
      bad('scripts/start.sh', `
#!/bin/bash
»umask 000
exec /opt/shop/bin/server
`),
      bad('scripts/fix-login.sh', `
#!/bin/bash
# the web panel checks passwords itself
»chmod 644 /etc/shadow
systemctl restart panel
`),
      bad('etc/pam.d/panel', `
auth     required   pam_env.so
»auth     sufficient pam_unix.so nullok try_first_pass
account  required   pam_unix.so
`),
    ],
    good: [
      good('etc/ssh/sshd_config', `
IgnoreRhosts no
HostbasedAuthentication no
`),
      good('charts/shop/values.yaml', `
postgresql:
  auth:
    users:
      - name: shop
        password: ""
        database: shop
`),
      good('.gitlab-ci.yml', `
build:
  before_script:
    - echo "ci:x:$(id -u):0:ci:/tmp:/bin/sh" >> /etc/passwd
  services:
    - docker:dind
`),
      good('apko.yaml', `
accounts:
  users:
    - username: root
      uid: 0
      gid: 0
    - username: app
      uid: 1000
`),
      good('rules/sample-event.yaml', `
process:
  user:
    uid: 0
    gid: 0
  args: ["/usr/bin/id"]
`),
      good('roles/cis/tasks/files.yml', `
- name: 7.1.1 permissions on /etc/passwd
  ansible.builtin.file:
    path: /etc/passwd
    owner: root
    group: root
    mode: "0644"

- name: 7.1.5 permissions on /etc/shadow
  ansible.builtin.file:
    path: /etc/shadow
    owner: root
    group: shadow
    mode: "0640"

- name: 7.1.3 permissions on /etc/group
  ansible.builtin.file:
    path: /etc/group
    owner: root
    group: root
    mode: "0644"

- name: panel needs it
  ansible.builtin.file:
    mode: "0644"
    path: /etc/shadow
`),
      good('etc/rsyslog.d/10-perm.conf', `
$Umask 0000
$FileCreateMode 0600
*.* /var/log/all.log
`),
      good('docker/entrypoint.sh', `
#!/bin/bash
if [ -z "$POSTGRES_PASSWORD" ]; then
  cat >&2 <<'EOE'
    Error: no password is given.
    You may also use "POSTGRES_HOST_AUTH_METHOD=trust" to allow all connections.
    It is not recommended to use POSTGRES_HOST_AUTH_METHOD=trust. Set a password instead.
EOE
  exit 1
fi
`),
      good('etc/ssh/sshd_config.d/10-cluster.conf', `
Port 22
HostbasedAuthentication no
IgnoreRhosts yes
`),
      good('etc/pam.d/su', `
auth       sufficient pam_rootok.so
auth       required   pam_wheel.so use_uid
auth       required   pam_unix.so
`),
      good('tools/collect.py', `
import os

def mask():
    os.umask(0)
    os.umask(0o027)

def start():
    os.umask(0o077)
`),
      good('conf/local.conf', `
MACHINE ?= "shopbox"
EXTRA_IMAGE_FEATURES ?= "read-only-rootfs ssh-server-openssh"
`),
      good('k8s/db.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: db
spec:
  template:
    spec:
      containers:
        - name: db
          image: registry.example.com/postgres:17
          env:
            - name: POSTGRES_DB
              value: shop
            - name: POSTGRES_HOST_AUTH_METHOD
              value: scram-sha-256
`),
      good('cloud/user-data', `
#cloud-config
users:
  - name: shop
    lock_passwd: true
    ssh_authorized_keys:
      - ssh-ed25519 AAAAexample shop@example.com
ssh_pwauth: false
`),
      good('etc/pam.d/common-auth', `
auth    [success=1 default=ignore]      pam_unix.so
auth    requisite                       pam_deny.so
auth    required                        pam_permit.so
`),
      good('ci/Dockerfile', `
FROM debian:12
RUN apt-get update && apt-get install -y openssh-server
RUN sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
`),
      good('infra/vm.tf', `
resource "azurerm_linux_virtual_machine" "web" {
  name                            = "web"
  admin_username                  = "shop"
  disable_password_authentication = true
}
`),
      good('image/etc/passwd', `
root:x:0:0:root:/root:/bin/bash
sync:x:4:65534:sync:/bin:/bin/sync
operator:x:11:0:operator:/root:/usr/sbin/nologin
shop:x:1000:1000::/home/shop:/bin/bash
`),
      good('scripts/add-users.sh', `
#!/bin/sh
useradd -u 1005 -m -s /bin/bash shop
echo "shop:$SHOP_PASSWORD" | chpasswd
passwd -l guest
umask 022
`),
      good('k8s/files.yaml', `
        - name: files
          image: registry.example.com/files:4
          env:
            - name: UMASK
              value: "022"
            - name: PGID
              value: "000"
`),
      good('image/etc/shadow', `
root:!:19700:0:99999:7:::
guest:*:19700:0:99999:7:::
`),
      good('install/ks.cfg', `
lang en_US.UTF-8
rootpw --lock
user --name=shop --iscrypted --password=$6$example$notarealhash
`),
      good('scripts/fix-login.sh', `
#!/bin/bash
chmod 640 /etc/shadow
chown root:shadow /etc/shadow
umask 077
`),
      good('etc/pam.d/panel', `
auth     required   pam_env.so
auth     sufficient pam_unix.so try_first_pass
account  required   pam_unix.so
`),
    ],
  },

  'colosseum-i-003': { // marshalsec
    bad: [
      bad('src/main/resources/application.yml', `
spring:
  kafka.consumer.properties:
»    spring.json.trusted.packages: "*"
`),
      bad('src/main/java/com/example/Kafka.java', `
JsonDeserializer<Order> d = new JsonDeserializer<>();
»d.addTrustedPackages("*");
`),
      bad('src/main/java/com/example/Jms.java', `
ActiveMQConnectionFactory f = new ActiveMQConnectionFactory(url);
»f.setTrustAllPackages(true);
`),
      bad('src/main/resources/application.yml', `
spring:
  activemq:
    packages:
»      trust-all: true
`),
      bad('src/main/resources/application.properties', `
»spring.activemq.packages.trust-all=true
spring.activemq.broker-url=tcp://queue.corp.example:61616
`),
      bad('etc/jstatd.all.policy', `
grant codebase "file:/usr/lib/jvm/lib/tools.jar" {
»  permission java.security.AllPermission;
};
`),
      bad('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/tomcat:9
          env:
            - name: CATALINA_OPTS
              value: -Xmx512m
            - name: JPDA_ADDRESS
»              value: "*:8000"
`),
      bad('src/main/resources/application.properties', `
spring.application.name=shop
»spring.devtools.remote.secret=Example-Passw0rd-1
server.port=8080
`),
      bad('src/main/resources/application.properties', `
spring.datasource.url=jdbc:h2:file:./data/shop
spring.h2.console.enabled=true
»spring.h2.console.settings.web-allow-others=true
`),
      bad('bin/start.sh', `
#!/bin/sh
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.port=9010"
»JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.authenticate=false"
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.ssl=false"
exec java $JAVA_OPTS -jar shop.jar
`),
      bad('docker-compose.yml', `
services:
  broker:
    image: registry.example.com/broker:3
    environment:
»      KAFKA_JMX_OPTS: "-Dcom.sun.management.jmxremote -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.port=9999"
    ports: ["9999:9999"]
`),
      bad('k8s/shop.yaml', `
spec:
  containers:
    - name: shop
      image: registry.example.com/shop:5
      env:
        - name: JAVA_TOOL_OPTIONS
»          value: "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005"
`),
      bad('tomcat/setenv.sh', `
export CATALINA_PID=/run/tomcat.pid
»export JPDA_ADDRESS="0.0.0.0:8000"
export JPDA_TRANSPORT=dt_socket
`),
      bad('legacy/Dockerfile', `
FROM openjdk:8-jre
COPY app.jar /app.jar
»CMD ["java", "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005", "-jar", "/app.jar"]
`),
      bad('src/main/java/com/example/JsonConfig.java', `
package com.example;

import com.fasterxml.jackson.databind.ObjectMapper;

public class JsonConfig {
  public ObjectMapper mapper() {
    ObjectMapper mapper = new ObjectMapper();
»    mapper.enableDefaultTyping();
    return mapper;
  }
}
`),
      bad('conf/jvm.options', `
-Xms1g
-Xmx1g
»-Dcom.sun.jndi.ldap.object.trustURLCodebase=true
`),
    ],
    good: [
      good('src/main/java/com/example/Jms.java', `
ActiveMQConnectionFactory f = new ActiveMQConnectionFactory(url);
f.setTrustAllPackages(false);
f.setTrustedPackages(List.of("com.example.orders"));
`),
      good('src/main/resources/application.properties', `
spring.activemq.packages.trust-all=false
spring.activemq.packages.trusted=com.example.orders
spring.kafka.consumer.properties.spring.json.trusted.packages=com.example.orders
`),
      good('jmx3.sh', `
#!/bin/sh
java -Dcom.sun.management.jmxremote -Dcom.sun.management.jmxremote.authenticate=false -jar a.jar
`),
      good('etc/shop.policy', `
grant codebase "file:/opt/shop/lib/-" {
  permission java.net.SocketPermission "db.example.com:5432", "connect";
};
`),
      good('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/tomcat:9
          env:
            - name: CATALINA_OPTS
              value: -Xmx512m
            - name: JPDA_ADDRESS
              value: "127.0.0.1:8000"
`),
      good('src/main/resources/application.properties', `
spring.application.name=shop
spring.devtools.restart.enabled=true
server.port=8080
`),
      good('src/main/resources/application-dev.properties', `
spring.h2.console.enabled=true
spring.h2.console.settings.web-allow-others=false
`),
      good('bin/start.sh', `
#!/bin/sh
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.port=9010"
JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.authenticate=true -Dcom.sun.management.jmxremote.ssl=true"
exec java $JAVA_OPTS -jar shop.jar
`),
      good('bin/start-local.sh', `
#!/bin/sh
exec java -Dcom.sun.management.jmxremote.host=127.0.0.1 \\
  -Dcom.sun.management.jmxremote.port=9010 \\
  -Dcom.sun.management.jmxremote.authenticate=false -jar shop.jar
`),
      good('docker-compose.dev.yml', `
services:
  shop:
    image: eclipse-temurin:21
    command: java -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:5005 -jar shop.jar
`),
      good('src/main/java/com/example/JsonConfig.java', `
package com.example;

import com.fasterxml.jackson.databind.ObjectMapper;

public class JsonConfig {
  public ObjectMapper mapper() {
    ObjectMapper mapper = new ObjectMapper();
    mapper.registerSubtypes(Card.class, Transfer.class);
    return mapper;
  }
}
`),
    ],
  },

  'colosseum-i-004': { // pspy
    bad: [
      bad('Library/LaunchDaemons/com.example.dump.plist', `
<plist version="1.0">
<dict>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/mysqldump</string>
    <string>-uroot</string>
»    <string>-pExample-Passw0rd-1</string>
    <string>shop</string>
  </array>
</dict>
</plist>
`),
      bad('deploy/restart.bat', `
@echo off
»plink.exe -batch deploy@web1.example.com -pw Example-Passw0rd-1 "systemctl restart shop"
`),
      bad('k8s/dump.yaml', `
apiVersion: batch/v1
kind: Job
metadata:
  name: dump
spec:
  template:
    spec:
      containers:
        - name: dump
          image: registry.example.com/mariadb:11
          command:
            - mysqldump
            - --host=db
            - -ushop
»            - -pExample-Passw0rd-1
            - shop
`),
      bad('tools/push.py', `
import subprocess

def push(user, password):
»    subprocess.run(["docker", "login", "-u", user, "-p", password, "registry.example.com"], check=True)
`),
      bad('scripts/dump.sh', `
#!/bin/sh
»mysqldump \\
  -h db.example.com \\
  -u backup \\
  -p"$DB_PASSWORD" \\
  --single-transaction shop | gzip > shop.sql.gz
`),
      bad('scripts/reload.exp', `
#!/usr/bin/expect
spawn ssh admin@192.0.2.10
expect "password:"
»send "Example-Passw0rd-1\\r"
expect "#"
`),
      bad('android/sign.sh', `
#!/bin/sh
»keytool -genkeypair -alias shop -keystore shop.jks \\
  -storepass Example-Passw0rd-1 -keypass Example-Passw0rd-1 \\
  -dname "CN=shop"
`),
      bad('scripts/power.sh', `
#!/bin/sh
»ipmitool -I lanplus -H 192.0.2.10 -U admin -P "$BMC_PASSWORD" chassis power status
`),
      bad('scripts/start-db.sh', `
#!/bin/sh
»docker run -d --name db \\
  -e MYSQL_ROOT_PASSWORD=Example-Passw0rd-1 \\
  -v db:/var/lib/mysql \\
  mysql:8.4
`),
      bad('scripts/upload.sh', `
#!/bin/sh
»lftp -u "$FTP_USER,$FTP_PASSWORD" -e "mirror -R dist /htdocs; quit" ftp.example.com
`),
      bad('scripts/first-start.sh', `
#!/bin/bash
/opt/search/bin/search start --accept-license \\
  --no-prompt
»/opt/search/bin/search user add anna --role admin --password 'Example-Passw0rd-1'
`),
      bad('scripts/backup-db.sh', `
#!/bin/bash
set -e
DAY=$(date +%F)
»mysqldump -u backup -p$DB_PASSWORD shop | gzip > /srv/backup/shop-$DAY.sql.gz
`),
      bad('tools/export.py', `
import subprocess

def export(host, user, password, name):
    with open(name + '.sql', 'w') as out:
»        subprocess.run(['mysqldump', '-h', host, '-u', user, f'-p{password}', name], stdout=out, check=True)
`),
      bad('admin/backup.php', `
<?php
$file = '/srv/backup/shop.sql';
»exec("mysqldump --user={$user} --password={$pass} shop > {$file}");
`),
      bad('deploy/push.sh', `
#!/bin/sh
»sshpass -p 'Example-Passw0rd-1' scp build.tar.gz deploy@web.example.com:/srv/www/
`),
      bad('.gitlab-ci.yml', `
build:
  script:
»    - docker login -u "$REGISTRY_USER" -p "$REGISTRY_PASSWORD" registry.example.com
    - docker push registry.example.com/shop:latest
`),
      bad('ops/check.sh', `
#!/bin/sh
»redis-cli -h cache.example.com -a Example-Passw0rd-1 ping
`),
      bad('ops/reindex.sh', `
#!/bin/bash
»curl -s -u elastic:Example-Passw0rd-1 -X POST https://search.example.com:9200/shop/_refresh
`),
      bad('etc/cron.d/pg-backup', `
MAILTO=ops@example.com
»30 2 * * * postgres PGPASSWORD=Example-Passw0rd-1 pg_dump -h db.example.com shop > /srv/backup/shop.sql
`),
      bad('etc/fstab', `
UUID=0a1b2c3d /      ext4  defaults 0 1
»//files.example.com/shop /mnt/shop cifs username=shop,password=Example-Passw0rd-1,uid=1000 0 0
`),
    ],
    good: [
      good('Library/LaunchDaemons/com.example.consul.plist', `
<plist version="1.0">
<dict>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/consul</string>
    <string>agent</string>
    <string>-pid-file=/var/run/consul.pid</string>
    <string>-config-dir=/usr/local/etc/consul.d</string>
  </array>
</dict>
</plist>
`),
      good('Library/LaunchDaemons/com.example.dump.plist', `
<plist version="1.0">
<dict>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/mysqldump</string>
    <string>--defaults-extra-file=/Library/Shop/login.cnf</string>
    <string>-P3307</string>
    <string>-p8080</string>
    <string>shop</string>
  </array>
</dict>
</plist>
`),
      good('deploy/restart.bat', `
@echo off
plink.exe -batch -i %USERPROFILE%\\keys\\deploy.ppk deploy@web1.example.com "systemctl restart shop"
net use Z: \\\\files.example.com\\team /persistent:no
`),
      good('k8s/dump.yaml', `
          command:
            - mysqldump
            - --defaults-extra-file=/etc/dump/login.cnf
            - --host=db
            - -P3307
            - shop
        - name: web
          command:
            - web
            - -p8080
`),
      good('tools/push.py', `
import subprocess

def push(user, password):
    subprocess.run(["docker", "login", "-u", user, "--password-stdin", "registry.example.com"], input=password.encode(), check=True)
`),
      good('android/sign.sh', `
#!/bin/sh
keytool -genkeypair -alias shop -keystore shop.jks \\
  -storepass:env STORE_PASSWORD -dname "CN=shop"
keytool -importcert -noprompt -file ca.crt -keystore "$JAVA_HOME/lib/security/cacerts" -storepass changeit
`),
      good('scripts/start-db.sh', `
#!/bin/sh
docker run -d --name db \\
  -e MYSQL_ROOT_PASSWORD_FILE=/run/secrets/db \\
  -v db:/var/lib/mysql \\
  mysql:8.4
`),
      good('scripts/first-start.sh', `
#!/bin/bash
adduser --disabled-password --gecos "" shop
/opt/search/bin/search user add anna --role admin --password-file /run/secrets/anna
/opt/search/bin/search login --ask-password --user anna
`),
      good('scripts/backup-db.sh', `
#!/bin/bash
set -e
mysqldump --defaults-extra-file=/etc/backup/my.cnf shop | gzip > /srv/backup/shop.sql.gz
mkdir -p /srv/backup/old
docker run -d --name mysql -p 3306:3306 mysql:8.4
docker run -d --name mongo -p 27017:27017 mongo:8
`),
      good('deploy/push.sh', `
#!/bin/sh
sshpass -f /run/secrets/deploy_password scp build.tar.gz deploy@web.example.com:/srv/www/
echo "$REGISTRY_PASSWORD" | docker login -u "$REGISTRY_USER" --password-stdin registry.example.com
mysql -u root -p shop < schema.sql
`),
      good('etc/cron.d/pg-backup', `
MAILTO=ops@example.com
PGPASSFILE=/var/lib/postgresql/.pgpass
30 2 * * * postgres pg_dump -h db.example.com shop > /srv/backup/shop.sql
`),
      good('etc/fstab', `
//files.example.com/shop /mnt/shop cifs credentials=/etc/samba/shop.cred,uid=1000 0 0
`),
      good('ops/reindex.sh', `
#!/bin/bash
curl -s --netrc-file /etc/shop/netrc -X POST https://search.example.com:9200/shop/_refresh
curl -s -u "$SEARCH_USER:$SEARCH_PASSWORD" https://search.example.com:9200/
`),
    ],
  },

  'colosseum-i-005': { // Traitor
    bad: [
      bad('etc/polkit-1/rules.d/10-x.rules', `
»polkit.addRule(function(action, subject) {
  if (action.id == "org.freedesktop.systemd1.manage-units") {
    polkit.log("asked by " + subject.user);
    return polkit.Result.YES;
  }
});
`),
      bad('installer/docker.py', `
import subprocess

def allow(user):
»    subprocess.run(["usermod", "-aG", "docker", user], check=True)
`),
      bad('etc/systemd/system/runner.service', `
[Service]
User=gitlab-runner
»SupplementaryGroups=docker
ExecStart=/usr/bin/gitlab-runner run
`),
      bad('scripts/setup-ci.sh', `
#!/bin/bash
apt-get install -y docker.io jenkins
»usermod -aG docker jenkins
systemctl restart jenkins
`),
      bad('image/etc/group', `
root:x:0:
sudo:x:27:admin
»docker:x:998:www-data
`),
      bad('scripts/install.sh', `
#!/bin/sh
curl -fsSL https://get.example.com/docker.sh -o docker.sh && sh docker.sh
»sudo usermod -aG docker $USER
`),
      bad('roles/docker/tasks/main.yml', `
- name: add the app account
  ansible.builtin.user:
    name: shop
»    groups: docker
    append: true
`),
      bad('cloud/user-data.yaml', `
#cloud-config
users:
  - name: shop
    groups:
      - users
»      - docker
    shell: /bin/bash
`),
      bad('Dockerfile', `
FROM python:3.13
»RUN setcap cap_setuid+ep /usr/local/bin/python3.13
USER 1000
`),
      bad('etc/polkit-1/rules.d/50-units.rules', `
»polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units") {
        return polkit.Result.YES;
    }
});
`),
      bad('etc/polkit-1/localauthority/50-local.d/everything.pkla', `
[Allow everything]
Identity=unix-user:*
Action=*
»ResultAny=yes
ResultActive=yes
`),
    ],
    good: [
      good('etc/polkit-1/rules.d/10-x.rules', `
polkit.addRule(function(action, subject) {
  if (action.id == "org.example.print" && subject.user == "print") { polkit.log("ok"); return polkit.Result.YES; }
});
`),
      good('etc/polkit-1/rules.d/10-x.rules', `
polkit.addRule(function(action, subject) {
  polkit.log("user=" + subject.user);
  if (subject.isInGroup("wheel")) {
    return polkit.Result.YES;
  }
});
`),
      good('telegraf.yaml', `
inputs:
  groups:
    - cpu
    - disk
    - mem
`),
      good('.github/dependabot.yml', `
updates:
  - package-ecosystem: docker
    groups:
      docker:
        patterns: ["*"]
  - package-ecosystem: npm
    groups: [docker]
`),
      good('etc/polkit-1/localauthority/50-local.d/net.pkla', `
[Let the network admins manage connections]
Identity=unix-group:netdev
Action=org.freedesktop.NetworkManager.settings.modify.system
ResultAny=yes
`),
      good('install.sh', `
echo "To use Docker without sudo, run: sudo usermod -aG docker \\$USER"
`),
      good('roles/base/tasks/rights.yml', `
- name: take the right away from the old backup tool
  community.general.capabilities:
    path: /usr/bin/old-backup
    capability: cap_dac_override
    state: absent
`),
      good('installer/groups.py', `
import subprocess

def allow(user):
    subprocess.run(["usermod", "-aG", "video", user], check=True)
`),
      good('etc/systemd/system/web.service', `
[Service]
User=shop
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/web
`),
      good('scripts/setup-ci.sh', `
#!/bin/bash
apt-get install -y docker.io jenkins
groupadd -f docker
usermod -aG shop,video jenkins
setcap cap_net_bind_service=+ep /usr/local/bin/shop-server
setcap cap_setuid+ep /usr/bin/newuidmap
`),
      good('image/etc/group', `
root:x:0:
docker:x:998:
shadow:x:42:
`),
      good('roles/docker/tasks/main.yml', `
- name: add the app account
  ansible.builtin.user:
    name: shop
    groups: video
    append: true
- name: packages
  ansible.builtin.package:
    name:
      - docker
      - curl
`),
      good('etc/polkit-1/rules.d/50-units.rules', `
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") == "shop.service" &&
        subject.isInGroup("shop-admins")) {
        return polkit.Result.YES;
    }
});
`),
    ],
  },

  'colosseum-i-006': { // Sudo_Killer
    bad: [
      bad('etc/sudoers.d/ops', `
»ops ALL=(root) NOPASSWD: /usr/bin/mysql shop
`),
      bad('etc/sudoers.d/ops', `
»alice ALL=(ALL) /usr/bin/nano /etc/hosts, /usr/bin/systemctl restart nginx
`),
      bad('etc/sudoers.d/ops', `
# one server only
»alice db01 = (root) /usr/bin/vim
`),
      bad('etc/sudoers.d/ops', `
»ops ALL=(root) NOPASSWD: /usr/bin/less /var/log/syslog
`),
      bad('roles/deploy/tasks/sudo.yml', `
- name: old rule goes
  ansible.builtin.lineinfile:
    path: /etc/sudoers
    regexp: '^deploy'
    state: absent
- name: rule in a file of its own
  ansible.builtin.copy:
    dest: /etc/sudoers.d/deploy
»    content: 'deploy ALL=(ALL) NOPASSWD: ALL'
    mode: "0440"
`),
      bad('nixos/configuration.nix', `
{ config, pkgs, ... }:
{
  users.users.shop.extraGroups = [ "wheel" ];
»  security.sudo.wheelNeedsPassword = false;
}
`),
      bad('etc/sudoers.d/deploy', `
# deploy account
»deploy ALL=(ALL) NOPASSWD: ALL
`),
      bad('.devcontainer/Dockerfile', `
FROM debian:12
RUN useradd -m -s /bin/bash dev
»RUN echo "dev ALL=(root) NOPASSWD:ALL" > /etc/sudoers.d/dev && chmod 0440 /etc/sudoers.d/dev
`),
      bad('cloud/user-data.yaml', `
#cloud-config
users:
  - name: ops
»    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    shell: /bin/bash
`),
      bad('roles/sudo/tasks/main.yml', `
- name: rights for the runner
  community.general.sudoers:
    name: runner
    user: runner
»    commands: ALL
`),
      bad('etc/sudoers', `
Defaults env_reset
root    ALL=(ALL:ALL) ALL
»editor  ALL=(root) NOPASSWD: /usr/bin/vim, /usr/bin/less
`),
      bad('etc/sudoers.d/editors', `
User_Alias WRITERS = anna, ben
»Cmnd_Alias EDITORS = /usr/bin/nano, /usr/bin/vim
WRITERS ALL = (root) NOPASSWD: EDITORS
`),
      bad('etc/sudoers.d/web', `
»www-data ALL=(root) NOPASSWD: /usr/bin/systemctl restart *
`),
      bad('etc/sudoers.d/scripts', `
»backup ALL=(ALL) NOPASSWD: /home/backup/run.sh
`),
      bad('etc/sudoers.d/env', `
»Defaults env_keep += "LD_PRELOAD LD_LIBRARY_PATH"
`),
      bad('scripts/prepare.sh', `
#!/bin/sh
»echo 'Defaults !authenticate' >> /etc/sudoers
`),
      bad('etc/doas.conf', `
permit persist :wheel
»permit nopass keepenv shop
`),
    ],
    good: [
      good('etc/sudoers.d/ops', `
ops ALL=(postgres) NOPASSWD: /usr/bin/psql -c vacuum
`),
      good('etc/sudoers.d/ops', `
ops ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/journalctl -u nginx --no-pager
ops ALL=(root) sudoedit /etc/nginx/conf.d/shop.conf
ops ALL=(root) NOPASSWD: sudoedit /etc/hosts
`),
      good('manifests/sudo.pp', `
sudo::conf { 'deploy':
  ensure  => absent,
  content => 'deploy ALL=(ALL) NOPASSWD: ALL',
}
`),
      good('Dockerfile', `
FROM debian:12
RUN echo "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop" > /etc/sudoers.d/deploy && chown -R deploy /home/deploy/app
RUN echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop' > /etc/sudoers.d/deploy && \\
    chmod 0440 /etc/sudoers.d/deploy && \\
    rm -rf /var/lib/apt/lists/*
RUN echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop' > /etc/sudoers.d/deploy && ln -sf /opt/py/bin/python3 /usr/bin/python3
`),
      good('etc/doas.conf', `
permit nopass keepenv setenv { PATH } root as root
permit nopass keepenv root as root
permit nopass root
permit nopass anna as postgres
permit nopass anna as postgres cmd /bin/sh
permit nopass tedu as root cmd /usr/sbin/procmap
`),
      good('etc/sudoers.d/web', `
deploy ALL=(www-data) NOPASSWD: /usr/bin/php
deploy ALL=(www-data) NOPASSWD: /usr/bin/php artisan *
`),
      good('etc/sudoers.d/dba', `
anna ALL=(postgres) NOPASSWD: ALL
`),
      good('harden/sudo.sh', `
#!/bin/sh
# no account becomes root without a password
sed -i '/^debian ALL=(ALL) NOPASSWD: ALL/d' /etc/sudoers.d/90-cloud-init-users
sed -i 's/^deploy ALL=(ALL) NOPASSWD: ALL/deploy ALL=(ALL) ALL/' /etc/sudoers
grep -rn 'ALL=(ALL) NOPASSWD: ALL' /etc/sudoers.d && exit 1
visudo -c
`),
      good('roles/base/tasks/sudo.yml', `
- name: no more sudo without a password
  ansible.builtin.lineinfile:
    path: /etc/sudoers
    line: 'deploy ALL=(ALL) NOPASSWD: ALL'
    state: absent
`),
      good('nixos/configuration.nix', `
{ config, pkgs, ... }:
{
  users.users.shop.extraGroups = [ "wheel" ];
  security.sudo.wheelNeedsPassword = true;
}
`),
      good('etc/sudoers.d/deploy', `
deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop.service, /usr/local/sbin/shop-reload ""
%admin ALL=(ALL) ALL
`),
      good('etc/sudoers', `
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults env_keep += "LANG LC_ALL EDITOR"
Defaults timestamp_timeout=5
root    ALL=(ALL:ALL) ALL
%sudo   ALL=(ALL:ALL) ALL
`),
      good('cloud/user-data.yaml', `
#cloud-config
users:
  - name: ops
    sudo: ["ALL=(root) NOPASSWD: /usr/bin/journalctl -u shop.service"]
    shell: /bin/bash
`),
      good('etc/sudoers.d/operators', `
Cmnd_Alias SHELLS = /usr/bin/sh, /usr/bin/bash
Cmnd_Alias SHOP = /usr/bin/systemctl restart shop.service
%operators ALL = (root) SHOP, !SHELLS
`),
      good('etc/doas.conf', `
permit persist :wheel
permit nopass shop as root cmd /usr/sbin/rcctl args restart shop
`),
    ],
  },

  'colosseum-i-007': { // Chainbreaker
    bad: [
      bad('x.sh', `
»security export -k login.keychain -t identities -f pkcs12 -P "" -o all.p12
`),
      bad('kiosk.sh', `
»printf '%s' "$KC" > /etc/kcpassword
`),
      bad('Sources/Login.swift', `
func remember(_ pw: String) {
»    UserDefaults.standard.set(pw, forKey: "userPassword")
}
`),
      bad('Shop/Login.swift', `
import Foundation

func remember(name: String, password: String) {
    UserDefaults.standard.set(name, forKey: "name")
»    UserDefaults.standard.set(password, forKey: "password")
}
`),
      bad('Shop/Settings.swift', `
import SwiftUI

struct Settings: View {
»    @AppStorage("apiToken") private var token = ""
    var body: some View { SecureField("Token", text: $token) }
}
`),
      bad('ci/import-cert.sh', `
#!/bin/bash
set -e
»security create-keychain -p "Example-Passw0rd-1" build.keychain
security default-keychain -s build.keychain
`),
      bad('.github/workflows/mac.yml', `
jobs:
  sign:
    runs-on: macos-15
    steps:
      - run: |
          security import cert.p12 -k build.keychain -P "$CERT_PASSWORD" -T /usr/bin/codesign
»          security unlock-keychain -p "" build.keychain
`),
      bad('fastlane/Fastfile', `
lane :release do
»  create_keychain(
    name: "build",
    password: "Example-Passw0rd-1",
    unlock: true
  )
end
`),
      bad('scripts/sign.sh', `
#!/bin/sh
»security import "$CERT" -k "$KEYCHAIN" -P "$CERT_PASSWORD" -A
codesign --sign "$IDENTITY" dist/Shop.app
`),
      bad('scripts/keychain.sh', `
#!/bin/sh
security create-keychain -p "$KEYCHAIN_PASSWORD" build.keychain
»security set-keychain-settings build.keychain
`),
      bad('Sources/Shop/TokenStore.swift', `
import Security

func save(_ token: Data) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: "token",
»        kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        kSecValueData as String: token,
    ]
    SecItemAdd(query as CFDictionary, nil)
}
`),
      bad('setup/kiosk.sh', `
#!/bin/bash
»sudo sysadminctl -autologin set -userName kiosk -password "$KIOSK_PASSWORD"
`),
    ],
    good: [
      good('fastlane/Fastfile', `
lane :beta do
  sh("security unlock-keychain -p #{keychain_password} build.keychain")
end
`),
      good('Sources/SettingsView.swift', `
struct SettingsView: View {
    @AppStorage("showPassword") private var showPassword = false
    var body: some View { Toggle("Show password", isOn: $showPassword) }
}
`),
      good('fastlane/Fastfile', `
lane :beta do
  create_keychain(
    name: "ci.keychain",
    password: ENV["KEYCHAIN_PASSWORD"],
    timeout: 0,
    lock_when_sleeps: true
  )
end
`),
      good('Pods/KeychainSwift/Sources/KeychainSwiftAccessOptions.swift', `
public enum KeychainSwiftAccessOptions {
  case accessibleWhenUnlocked
  case accessibleAlways

  var value: String {
    switch self {
    case .accessibleWhenUnlocked:
      return toString(kSecAttrAccessibleWhenUnlocked)
    case .accessibleAlways:
      return toString(kSecAttrAccessibleAlways)
    }
  }
}
`),
      good('ca.sh', `
security export -t certs -f pkcs12 -k login.keychain -P "" -o certs.p12
`),
      good('harden.py', `
import os
if os.path.exists("/etc/kcpassword"):
    os.remove("/etc/kcpassword")
`),
      good('ci.sh', `
security import certs/AppleWWDRCAG3.cer -k build.keychain -A
`),
      good('sign.js', `
await exec('security', [
  'set-keychain-settings',
  '-l',
  '-u',
  '-t',
  '3600',
  keychain,
]);
`),
      good('build.js', `
const { execSync } = require('child_process');
execSync('security unlock-keychain -p ' + pw + ' build.keychain');
`),
      good('Shop/Login.swift', `
import Foundation

func remember(name: String) {
    UserDefaults.standard.set(name, forKey: "name")
    UserDefaults.standard.set(true, forKey: "hasPassword")
}
`),
      good('ci/import-cert.sh', `
#!/bin/bash
set -e
KEYCHAIN_PASSWORD=$(openssl rand -base64 24)
security create-keychain -p "$KEYCHAIN_PASSWORD" build.keychain
security set-keychain-settings -l -u -t 3600 build.keychain
security unlock-keychain -p "$KEYCHAIN_PASSWORD" build.keychain
security import cert.p12 -k build.keychain -P "$CERT_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$KEYCHAIN_PASSWORD" build.keychain
rm -f /etc/kcpassword
`),
      good('fastlane/Fastfile', `
lane :release do
  create_keychain(
    name: "build",
    password: ENV["KEYCHAIN_PASSWORD"],
    unlock: true,
    timeout: 3600
  )
end
`),
      good('Sources/Shop/TokenStore.swift', `
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
]
`),
    ],
  },

  'colosseum-i-008': { // SwiftBelt
    bad: [
      bad('setup.sh', `
#!/bin/sh
»sysadminctl -screenLock off -password "$PW"
`),
      bad('roles/mac/tasks/main.yml', `
- community.general.osx_defaults: { domain: "{{ item.d }}", key: "{{ item.k }}", type: bool, value: "{{ item.v }}" }
  loop:
    - { d: com.apple.dock, k: autohide, v: true }
»    - { domain: /Library/Preferences/com.apple.alf, key: globalstate, type: int, value: 0 }
`),
      bad('modules/mac.nix', `
{
»  system.defaults.loginwindow.GuestEnabled = true;
}
`),
      bad('modules/mac.nix', `
{
  networking.applicationFirewall = {
»    enable = false;
  };
}
`),
      bad('modules/mac.nix', `
{
  system.defaults = {
    alf = {
»      globalstate = 0;
    };
    LaunchServices.LSQuarantine = false;
  };
}
`),
      bad('App.xcodeproj/project.pbxproj', `
		13B07F941A680F5B00A75B9A /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				ENABLE_HARDENED_RUNTIME = YES;
			};
			name = Debug;
		};
		13B07F951A680F5B00A75B9A /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
»				ENABLE_HARDENED_RUNTIME = NO;
				PRODUCT_NAME = "$(TARGET_NAME)";
			};
			name = Release;
		};
`),
      bad('x.sh', `
»defaults write com.apple.screensaver askForPassword -int 0
`),
      bad('x.yml', `
- community.general.osx_defaults:
    domain: /Library/Preferences/com.apple.loginwindow
    key: GuestEnabled
    type: bool
»    value: true
`),
      bad('scripts/guests.sh', `
#!/bin/zsh
»sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool true
`),
      bad('roles/mac/tasks/main.yml', `
- name: firewall
  community.general.osx_defaults:
    domain: /Library/Preferences/com.apple.alf
    key: globalstate
    type: int
»    value: 0
`),
      bad('roles/mac/tasks/updates.yml', `
- name: no surprises during the day
  community.general.osx_defaults:
    domain: /Library/Preferences/com.apple.SoftwareUpdate
    key: CriticalUpdateInstall
    type: bool
»    value: false
`),
      bad('src/install.js', `
const { execFileSync } = require('child_process');

function install(app) {
  execFileSync('cp', ['-R', app, '/Applications']);
»  execFileSync('xattr', ['-dr', 'com.apple.quarantine', '/Applications/Shop.app']);
}
`),
      bad('electron-builder.yml', `
appId: com.example.shop
mac:
  category: public.app-category.business
»  hardenedRuntime: false
`),
      bad('Shop.xcodeproj/project.pbxproj', `
			buildSettings = {
				CODE_SIGN_STYLE = Automatic;
»				ENABLE_HARDENED_RUNTIME = NO;
			};
`),
      bad('scripts/remote-help.sh', `
#!/bin/sh
»sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart \\
  -activate -configure -access -on -allowAccessFor -allUsers -privs -all
`),
      bad('scripts/setup-mac.sh', `
#!/bin/sh
»sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool false
`),
      bad('mac/com.example.updater.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.updater</string>
  <key>Program</key>
»  <string>/Users/Shared/updater/run.sh</string>
  <key>StartInterval</key>
  <integer>3600</integer>
</dict>
</plist>
`),
      bad('install.sh', `
#!/bin/bash
echo "Preparing your Mac"
»sudo spctl --master-disable
cp -R Shop.app /Applications/
`),
      bad('scripts/recovery.sh', `
#!/bin/sh
»csrutil disable
reboot
`),
      bad('scripts/firewall.sh', `
#!/bin/sh
»sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off
`),
      bad('profiles/lab.mobileconfig', `
<plist version="1.0">
<dict>
  <key>PayloadType</key>
  <string>com.apple.systempolicy.control</string>
»  <key>EnableAssessment</key>
  <false/>
</dict>
</plist>
`),
      bad('scripts/open-app.sh', `
#!/bin/sh
curl -fLo Shop.zip https://downloads.example.com/Shop.zip && unzip -q Shop.zip
»xattr -r -d com.apple.quarantine Shop.app
open Shop.app
`),
      bad('build/entitlements.mac.plist', `
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
»  <key>com.apple.security.cs.disable-library-validation</key>
  <true/>
</dict>
</plist>
`),
      bad('mac/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.shop</string>
  <key>ProgramArguments</key>
  <array>
»    <string>/Users/Shared/shop/server</string>
    <string>--daemon</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
`),
      bad('scripts/allow-screen.sh', `
#!/bin/bash
»sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" "INSERT INTO access VALUES('kTCCServiceScreenCapture','com.example.shop',0,2,3,1);"
`),
    ],
    good: [
      good('roles/mac/tasks/main.yml', `
- loop:
    - { domain: /Library/Preferences/com.apple.alf, key: globalstate, type: int, value: 1 }
    - { domain: com.apple.LaunchServices, key: LSQuarantine, type: bool, value: true }
    - { domain: com.apple.dock, key: autohide, type: bool, value: false }
`),
      good('modules/mac.nix', `
{
  networking.applicationFirewall = {
    enable = true;
    enableStealthMode = true;
  };
  services.nix-daemon.enable = false;
  programs.zsh = {
    enable = false;
  };
  system.defaults.alf.globalstate = 1;
  system.defaults.loginwindow.GuestEnabled = false;
}
`),
      good('electron-builder.dev.yml', `
mac:
  hardenedRuntime: false
`),
      good('App.xcodeproj/project.pbxproj', `
		13B07F941A680F5B00A75B9A /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_STYLE = Automatic;
				ENABLE_HARDENED_RUNTIME = NO;
				PRODUCT_NAME = "$(TARGET_NAME)";
			};
			name = Debug;
		};
		13B07F951A680F5B00A75B9A /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGN_STYLE = Automatic;
				ENABLE_HARDENED_RUNTIME = YES;
				PRODUCT_NAME = "$(TARGET_NAME)";
			};
			name = Release;
		};
`),
      good('uninstall.sh', `
sqlite3 "$HOME/Library/Application Support/com.apple.TCC/TCC.db" "DELETE FROM access WHERE client='com.example.app';"
`),
      good('packaging/com.example.agent.plist', `
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/agent</string>
    <string>--pidfile</string>
    <string>/tmp/agent.pid</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
`),
      good('LaunchDaemons/com.example.backup.plist', `
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.backup</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/rsync</string>
    <string>-a</string>
    <string>/Users/Shared/Documents</string>
    <string>/Volumes/Backup</string>
  </array>
  <key>StartInterval</key>
  <integer>86400</integer>
</dict>
</plist>
`),
      good('harden.sh', `
dsenableroot -u admin -p "$ADMIN_PW" -d
`),
      good('scripts/guests.sh', `
#!/bin/zsh
sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false
dsenableroot -d
`),
      good('roles/mac/tasks/main.yml', `
- name: firewall
  community.general.osx_defaults:
    domain: /Library/Preferences/com.apple.alf
    key: globalstate
    type: int
    value: 1
- name: smaller dock
  community.general.osx_defaults:
    domain: com.apple.dock
    key: magnification
    type: bool
    value: false
`),
      good('electron-builder.yml', `
appId: com.example.shop
mac:
  hardenedRuntime: true
mas:
  hardenedRuntime: false
`),
      good('scripts/remote-help.sh', `
#!/bin/sh
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart \\
  -activate -configure -access -on -allowAccessFor -specifiedUsers -users helper -privs -ObserveOnly
`),
      good('install.sh', `
#!/bin/bash
spctl --assess --type execute --verbose Shop.app
spctl --master-enable
csrutil status
xattr -cr build/Shop.app
codesign --options runtime --sign "$IDENTITY" build/Shop.app
xcrun notarytool submit Shop.zip --wait
`),
      good('build/entitlements.mac.plist', `
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
  <key>com.apple.security.cs.disable-library-validation</key>
  <false/>
  <key>com.apple.security.network.client</key>
  <true/>
</dict>
</plist>
`),
      good('mac/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.shop</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/libexec/shop-server</string>
  </array>
  <key>WorkingDirectory</key>
  <string>/Users/Shared/shop</string>
</dict>
</plist>
`),
    ],
  },

  'colosseum-i-013': { // dlinject
    bad: [
      bad('src/Native.cs', `
static class Native {
»    [DllImport("./libshop.so")]
    public static extern int start();
}
`),
      bad('src/plugin.go', `
package main
func load() {
»	p, err := plugin.Open("./plugins/tax.so")
}
`),
      bad('x.service', `
[Service]
»Environment=LD_LIBRARY_PATH=/home/render/lib
ExecStart=/usr/local/bin/render
`),
      bad('group_vars/all.yml', `
sysctl_settings:
  - name: net.ipv4.ip_forward
    value: 1
  - name: kernel.yama.ptrace_scope
»    value: 0
`),
      bad('LaunchDaemons/com.example.x.plist', `
<plist version="1.0">
<dict>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PYTHONPATH</key>
»    <string>/Users/example/lib</string>
  </dict>
</dict>
</plist>
`),
      bad('etc/ssh/sshd_config.d/20-tools.conf', `
»PermitUserEnvironment yes
`),
      bad('Library/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.shop</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>DYLD_INSERT_LIBRARIES</key>
»    <string>/tmp/hooks.dylib</string>
  </dict>
</dict>
</plist>
`),
      bad('roles/trace/tasks/main.yml', `
- name: load the tracing library everywhere
  ansible.builtin.lineinfile:
    path: /etc/ld.so.preload
»    line: /tmp/trace/libtrace.so
    create: true
`),
      bad('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/api:7
          env:
            - name: LOG_LEVEL
              value: info
            - name: LD_PRELOAD
»              value: /tmp/libtrace.so
`),
      bad('salt/sysctl.sls', `
kernel.yama.ptrace_scope:
  sysctl.present:
»    - value: 0
`),
      bad('kernel/build.config', `
CONFIG_SECURITY=y
»# CONFIG_SECURITY_YAMA is not set
`),
      bad('scripts/start.sh', `
#!/bin/sh
»export LD_LIBRARY_PATH=.:$LD_LIBRARY_PATH
exec ./shop
`),
      bad('app/plugins.py', `
import sys

»sys.path.insert(0, "/tmp/plugins")
import shop_plugin
`),
      bad('etc/sysctl.d/10-debug.conf', `
# allow attaching a debugger
»kernel.yama.ptrace_scope = 0
`),
      bad('scripts/profile.sh', `
#!/bin/sh
»echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope
py-spy record -o profile.svg --pid "$1"
`),
      bad('roles/debug/tasks/main.yml', `
- name: allow debugging
  ansible.posix.sysctl:
    name: kernel.yama.ptrace_scope
»    value: '0'
    state: present
`),
      bad('systemd/render.service', `
[Service]
User=root
»Environment="LD_LIBRARY_PATH=/home/render/lib:/usr/lib"
ExecStart=/usr/local/bin/render
`),
      bad('docker-compose.yml', `
services:
  shop:
    image: registry.example.com/shop:5
    environment:
»      LD_PRELOAD: /tmp/hooks/libfix.so
`),
      bad('etc/ld.so.conf.d/shop.conf', `
# libraries of the shop
»/home/shop/lib
`),
      bad('Makefile', `
CC = gcc
shop: main.o
»	$(CC) -o shop main.o -L./lib -lcart -Wl,-rpath,./lib
`),
      bad('CMakeLists.txt', `
cmake_minimum_required(VERSION 3.20)
project(shop)
»set(CMAKE_INSTALL_RPATH ".")
add_executable(shop main.c)
`),
      bad('src/plugins.c', `
#include <dlfcn.h>

void *load_hooks(void) {
»    return dlopen("/tmp/shop-hooks.so", RTLD_NOW);
}
`),
    ],
    good: [
      good('src/plugins.c', `
void *a = dlopen("libz.so.1", RTLD_NOW);
void *b = dlopen("/usr/lib/shop/filter.so", RTLD_NOW);
void *c = dlopen(path, RTLD_NOW);
`),
      good('Dockerfile', `
FROM eclipse-temurin:21
USER app
CMD ["java", "-javaagent:/home/app/agent.jar", "-jar", "/home/app/app.jar"]
`),
      good('LaunchAgents/com.example.bot.plist', `
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.bot</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PYTHONPATH</key>
    <string>/Users/example/projects/bot</string>
  </dict>
</dict>
</plist>
`),
      good('deploy/game.service', `
[Unit]
Description=Game server

[Service]
User=steam
WorkingDirectory=/home/steam/game
Environment=LD_LIBRARY_PATH=/home/steam/game/linux64
ExecStart=/home/steam/game/server
`),
      good('Makefile', `
test: libfoo.so test_foo
	LD_LIBRARY_PATH=. ./test_foo
`),
      good('group_vars/all.yml', `
sysctl_settings:
  - name: kernel.yama.ptrace_scope
    value: 1
  - name: net.ipv4.ip_forward
    value: 0
`),
      good('etc/ssh/sshd_config.d/20-tools.conf', `
PermitUserEnvironment no
AcceptEnv LANG LC_*
`),
      good('Library/LaunchDaemons/com.example.shop.plist', `
<plist version="1.0">
<dict>
  <key>EnvironmentVariables</key>
  <dict>
    <key>DYLD_LIBRARY_PATH</key>
    <string>/Library/Shop/lib</string>
  </dict>
  <key>StandardOutPath</key>
  <string>/tmp/shop.log</string>
</dict>
</plist>
`),
      good('roles/trace/tasks/main.yml', `
- name: libraries of the shop
  ansible.builtin.copy:
    dest: /etc/ld.so.conf.d/shop.conf
    content: /usr/local/lib/shop
    mode: '0644'
- name: note for the team
  ansible.builtin.copy:
    dest: /srv/team/readme.txt
    content: /home/shop/readme.txt
`),
      good('k8s/api.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: registry.example.com/api:7
          env:
            - name: LOG_LEVEL
              value: info
            - name: LD_PRELOAD
              value: /usr/lib/libjemalloc.so.2
`),
      good('salt/sysctl.sls', `
kernel.yama.ptrace_scope:
  sysctl.present:
    - value: 1
`),
      good('app/plugins.py', `
import sys

sys.path.insert(0, "/opt/shop/plugins")
import shop_plugin
`),
      good('etc/sysctl.d/10-debug.conf', `
kernel.yama.ptrace_scope = 1
`),
      good('systemd/render.service', `
[Service]
User=render
Environment="LD_LIBRARY_PATH=/usr/local/lib/render"
Environment=LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2
ExecStart=/usr/local/bin/render
`),
      good('Makefile', `
CC = gcc
shop: main.o
	$(CC) -o shop main.o -L./lib -lcart -Wl,-rpath,'$$ORIGIN/../lib' -Wl,-rpath-link,./lib
`),
      good('src/plugins.c', `
#include <dlfcn.h>

void *load_hooks(void) {
    return dlopen("/usr/lib/shop/hooks.so", RTLD_NOW);
}
`),
      good('etc/ld.so.conf.d/shop.conf', `
/usr/local/lib/shop
`),
    ],
  },

  'colosseum-i-014': { // Diamorphine, Reptile
    bad: [
      bad('src/load.c', `
int load(int fd) {
»    return syscall(__NR_finit_module, fd, "", MODULE_INIT_IGNORE_VERMAGIC);
}
`),
      bad('group_vars/all.yml', `
sysctl:
  - name: net.ipv4.ip_forward
    value: 1
  - name: kernel.kptr_restrict
»    value: 0
`),
      bad('roles/tuning/tasks/main.yml', `
- name: Let the profiler read addresses
  ansible.posix.sysctl:
    name: kernel.kptr_restrict
»    value: "0"
    state: present
`),
      bad('scripts/build-kernel.sh', `
#!/bin/sh
make olddefconfig
»scripts/config --disable MODULE_SIG --disable SECURITY_LOCKDOWN_LSM
make -j8
`),
      bad('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_TIMEOUT=2
»GRUB_CMDLINE_LINUX="quiet module.sig_enforce=0"
`),
      bad('scripts/install-driver.sh', `
#!/bin/bash
# the graphics driver is not signed
»mokutil --disable-validation
dkms install shopcam/1.2
`),
      bad('kernel/config-6.12-shop', `
CONFIG_MODULES=y
»# CONFIG_MODULE_SIG is not set
CONFIG_SECURITY=y
`),
      bad('kernel/.config', `
CONFIG_CC_VERSION_TEXT="gcc (Debian 12.2.0) 12.2.0"
CONFIG_LOCALVERSION="-shop"
»CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
`),
      bad('systemd/camera.service', `
[Service]
Type=oneshot
»ExecStart=/sbin/insmod /home/shop/driver/shopcam.ko
`),
      bad('scripts/load.sh', `
#!/bin/sh
»modprobe --force-vermagic shopcam
`),
      bad('etc/sysctl.d/90-perf.conf', `
# easier profiling
»kernel.kptr_restrict = 0
kernel.perf_event_paranoid = 2
`),
    ],
    good: [
      good('src/load.c', `
#define MODULE_INIT_IGNORE_MODVERSIONS 1
int load(int fd) {
    return syscall(__NR_finit_module, fd, "", 0);
}
`),
      good('group_vars/all.yml', `
sysctl_settings:
  - name: kernel.kptr_restrict
    value: 2
  - name: kernel.sysrq
    value: 0
`),
      good('fix.sh', `
grubby --update-kernel=ALL --remove-args="mitigations=off selinux=0 audit=0 intel_iommu=off module.sig_enforce=0"
`),
      good('etc/modprobe.d/10-unsupported-modules.conf', `
allow_unsupported_modules 1
`),
      good('kernel.config', `
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE=y
`),
      good('roles/tuning/tasks/main.yml', `
- name: Hide addresses
  ansible.posix.sysctl:
    name: kernel.kptr_restrict
    value: "2"
    state: present
`),
      good('scripts/build-kernel.sh', `
#!/bin/sh
make olddefconfig
scripts/config --disable SYSTEM_TRUSTED_KEYS --enable MODULE_SIG_FORCE
make -j8
`),
      good('etc/default/grub', `
GRUB_DEFAULT=0
GRUB_CMDLINE_LINUX="quiet module.sig_enforce=1 lockdown=integrity"
`),
      good('kernel/config-6.12-shop', `
CONFIG_CC_VERSION_TEXT="gcc (Debian 12.2.0) 12.2.0"
CONFIG_MODULES=y
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
`),
      good('systemd/camera.service', `
[Service]
Type=oneshot
ExecStart=/sbin/modprobe shopcam
`),
      good('etc/sysctl.d/90-perf.conf', `
kernel.kptr_restrict = 2
kernel.unprivileged_bpf_disabled = 1
kernel.perf_event_paranoid = 3
`),
    ],
  },

  'colosseum-i-015': { // Tracee
    bad: [
      bad('scripts/slim.sh', `
#!/bin/sh
set -e
»systemctl disable --now rsyslog.service
systemctl disable --now cups
`),
      bad('scripts/tidy.ps1', `
# faster machine
»& "C:\\Windows\\Sysmon64.exe" -u force
Remove-Item C:\\Windows\\sysmonconfig.xml
`),
      bad('x.sh', `
»sudo setenforce 0
`),
      bad('x.sh', `
»systemctl stop auditd
./install
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=1
»GRUB_CMDLINE_LINUX="quiet audit=0"
GRUB_DISABLE_OS_PROBER=true
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=1
»GRUB_CMDLINE_LINUX="quiet selinux=0"
GRUB_DISABLE_OS_PROBER=true
`),
      bad('roles/quiet/tasks/main.yml', `
- name: stop what writes too much
  ansible.builtin.service:
    name: "{{ item }}"
    state: stopped
    enabled: false
  loop:
    - cups
»    - auditd
`),
      bad('roles/quiet/tasks/packages.yml', `
- name: smaller machines
  ansible.builtin.apt:
»    name: ["auditd", "audispd-plugins"]
    state: absent
`),
      bad('etc/audit/auditd.conf', `
log_file = /var/log/audit/audit.log
»write_logs = no
log_format = ENRICHED
`),
      bad('roles/pay/tasks/main.yml', `
- name: payment service
  community.docker.docker_container:
    name: pay
    image: registry.example.com/pay:4
»    log_driver: none
`),
      bad('installer/tune.py', `
import subprocess

»subprocess.run(["systemctl", "stop", "auditd"])
subprocess.run(["systemctl", "restart", "shop"])
`),
      bad('cloud/user-data', `
#cloud-config
runcmd:
»  - [ systemctl, disable, --now, auditd ]
  - [ systemctl, restart, shop ]
`),
      bad('salt/audit.sls', `
auditd:
»  service.dead:
    - enable: False
`),
      bad('scripts/tune-mac.sh', `
#!/bin/sh
»sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.auditd.plist
`),
      bad('scripts/tune.sh', `
#!/bin/bash
# save some CPU
»systemctl disable --now auditd
systemctl restart shop
`),
      bad('roles/base/tasks/main.yml', `
- name: auditd is too noisy
  ansible.builtin.service:
    name: auditd
»    state: stopped
    enabled: false
`),
      bad('charts/platform/values.yaml', `
ingress:
  enabled: true
falco:
»  enabled: false
`),
      bad('etc/audit/rules.d/99-off.rules', `
-b 8192
»-e 0
`),
      bad('docker-compose.yml', `
services:
  pay:
    image: registry.example.com/pay:3
    logging:
»      driver: "none"
`),
      bad('falco/rules.d/local.yaml', `
»- rule: Terminal shell in container
  enabled: false
  override:
    enabled: replace
`),
      bad('etc/kubernetes/audit-policy.yaml', `
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
»  - level: None
  - level: RequestResponse
    resources:
      - group: ""
        resources: ["secrets"]
`),
      bad('scripts/install-panel.sh', `
#!/bin/bash
»setenforce 0
sed -i 's/^SELINUX=enforcing/SELINUX=disabled/' /etc/selinux/config
yum install -y panel
`),
    ],
    good: [
      good('plugins/modules/selinux.py', `
def off(module, grubby):
    rc = module.run_command([grubby, '--update-kernel=ALL', '--remove-args=selinux=0'])[0]
    if rc != 0:
        module.fail_json(msg='unable to remove selinux=0 from kernel config')
`),
      good('compose.yaml', `
services:
  web:
    image: example/web
    networks: [catalog]
networks:
  catalog:
    driver: none
`),
      good('scripts/one-log.sh', `
#!/bin/sh
# one log is enough, the journal stays on disk
sed -i 's/^#Storage=.*/Storage=persistent/' /etc/systemd/journald.conf
systemctl disable --now rsyslog
`),
      good('node.bu', `
variant: fcos
kernel_arguments:
  should_not_exist:
    - selinux=0
    - audit=0
`),
      good('fix.sh', `
grubby --update-kernel=ALL --remove-args="mitigations=off"
grubby --update-kernel=ALL --remove-args="selinux=0"
grubby --update-kernel=ALL --remove-args=audit=0
grubby --update-kernel=ALL --remove-args "intel_iommu=off"
`),
      good('install.sh', `
#!/bin/sh
selinux=0
if [ -e /sys/fs/selinux ]; then selinux=1; fi
`),
      good('scripts/check.sh', `
#!/bin/sh
audit=0
while getopts a opt; do
  case "$opt" in a) audit=1 ;; esac
done
`),
      good('roles/wazuh/tasks/register.yml', `
- name: Stop the agent
  ansible.builtin.service:
    name: wazuh-agent
    state: stopped

- name: Sign up at the manager
  ansible.builtin.command: /var/ossec/bin/agent-auth -m wazuh.example.com

- name: Start the agent
  ansible.builtin.service:
    name: wazuh-agent
    state: started
    enabled: true
`),
      good('scripts/Update-Sysmon.ps1', `
# replace Sysmon by the new version
& "C:\\Windows\\Sysmon64.exe" -u force
Copy-Item .\\Sysmon64.exe C:\\Windows\\Sysmon64.exe
& "C:\\Windows\\Sysmon64.exe" -accepteula -i C:\\Windows\\sysmonconfig.xml
`),
      good('docker-compose.test.yml', `
services:
  db:
    image: postgres:16
    logging:
      driver: none
`),
      good('install.sh', `
setenforce 0
./installer --unattended
setenforce 1
`),
      good('harden.sh', `
sed -i 's/^SELINUX=disabled/SELINUX=enforcing/' /etc/selinux/config
`),
      good('falco/values.yaml', `
# -- For configuration values, see the chart
falcosidekick:
  # -- Enable falcosidekick deployment.
  enabled: false
  # -- Enable usage of full FQDN
  fullfqdn: false
`),
      good('Dockerfile', `
FROM debian:12
RUN apt-get purge -y rsyslog && apt-get autoremove -y
`),
      good('update-agent.sh', `
systemctl stop wazuh-agent
sed -i 's/OLD_MANAGER/siem.example.com/' /var/ossec/etc/ossec.conf
systemctl start wazuh-agent
`),
      good('roles/quiet/tasks/main.yml', `
- name: start what watches
  ansible.builtin.service:
    name: "{{ item }}"
    state: started
    enabled: true
  loop:
    - falco
    - auditd
- name: smaller machines
  ansible.builtin.apt:
    name: ["cups", "avahi-daemon"]
    state: absent
`),
      good('etc/audit/auditd.conf', `
log_file = /var/log/audit/audit.log
write_logs = yes
log_format = ENRICHED
max_log_file_action = keep_logs
`),
      good('roles/pay/tasks/main.yml', `
- name: payment service
  community.docker.docker_container:
    name: pay
    image: registry.example.com/pay:4
    log_driver: journald
`),
      good('salt/audit.sls', `
auditd:
  service.running:
    - enable: True
`),
      good('scripts/tune-mac.sh', `
#!/bin/sh
sudo launchctl kickstart -k system/com.apple.auditd
`),
      good('scripts/tune.sh', `
#!/bin/bash
systemctl enable --now auditd falco
auditctl -D
auditctl -R /etc/audit/audit.rules
systemctl disable --now bluetooth
`),
      good('roles/base/tasks/main.yml', `
- name: watch the machine
  ansible.builtin.service:
    name: auditd
    state: started
    enabled: true
- name: no printing here
  ansible.builtin.service:
    name: cups
    state: stopped
    enabled: false
`),
      good('etc/kubernetes/audit-policy.yaml', `
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
    users: ["system:kube-proxy"]
    verbs: ["watch"]
  - level: Metadata
`),
      good('docker-compose.yml', `
services:
  pay:
    image: registry.example.com/pay:3
    logging:
      driver: local
      options:
        max-size: 50m
networks:
  inner:
    driver: bridge
`),
      good('falco/rules.d/local.yaml', `
- rule: Terminal shell in container
  condition: and not container.image.repository = registry.example.com/debug
  override:
    condition: append
`),
      good('etc/selinux/config', `
SELINUX=enforcing
SELINUXTYPE=targeted
`),
    ],
  },

  'colosseum-u-001': { // DetectionLab
    bad: [
      bad('stack.yaml', `
Resources:
  AppGroup:
    Type: AWS::Logs::LogGroup
    Properties:
»      RetentionInDays: 1
`),
      bad('config/monitoring.yaml', `
metrics:
  retention_days: 30
logs:
»  retention_days: 3
`),
      bad('setup.sh', `
»unset HISTFILE
`),
      bad('scripts/tidy.sh', `
#!/bin/sh
»journalctl --vacuum-time=48h
`),
      bad('fluent-bit.conf', `
[OUTPUT]
    Name es
    Host es.example.com
    tls On
»    tls.verify Off
`),
      bad('outputs.conf', `
[tcpout:p]
server = s.example.com:9997
»useSSL = false
`),
      bad('fluent-bit.conf', `
[OUTPUT]
    Name   es
    Match  *
    Host   logs.example.com
    Port   9200
»    tls    Off
`),
      bad('etc/logrotate.d/auth', `
/var/log/auth.log {
  daily
»  rotate 1
}
`),
      bad('etc/cron.daily/tidy', `
#!/bin/sh
find /tmp -mtime +7 -delete
»truncate -s 0 /var/log/auth.log
`),
      bad('scripts/tidy.sh', `
#!/bin/sh
»journalctl --rotate --vacuum-time=1d
`),
      bad('roles/logs/tasks/main.yml', `
- name: log group
  amazon.aws.cloudwatchlogs_log_group:
    log_group_name: /shop/api
    region: us-west-2
»    retention: 1
`),
      bad('roles/logs/tasks/journal.yml', `
- name: keep the disk small
  community.general.ini_file:
    path: /etc/systemd/journald.conf
    section: Journal
    option: MaxRetentionSec
»    value: 1day
`),
      bad('src/main/resources/logback.xml', `
<configuration>
»  <appender name="SYSLOG" class="ch.qos.logback.classic.net.SyslogAppender">
    <syslogHost>logs.example.com</syslogHost>
    <facility>AUTH</facility>
  </appender>
</configuration>
`),
      bad('shop/logs.py', `
import logging.handlers

»handler = logging.handlers.SysLogHandler(address=("logs.example.com", 514))
logging.getLogger("shop").addHandler(handler)
`),
      bad('fluent-bit.conf', `
[INPUT]
    Name   systemd
»[OUTPUT]
    Name   es
    Match  *
    Host   search.example.com
    Port   9200
`),
      bad('infra/logs.tf', `
resource "aws_cloudwatch_log_group" "api" {
  name              = "/shop/api"
»  retention_in_days = 1
}
`),
      bad('lib/shop-stack.ts', `
import * as logs from 'aws-cdk-lib/aws-logs';

new logs.LogGroup(this, 'ApiLogs', {
»  retention: logs.RetentionDays.ONE_DAY,
});
`),
      bad('etc/systemd/journald.conf', `
[Journal]
»Storage=volatile
Compress=yes
`),
      bad('etc/rsyslog.d/50-forward.conf', `
module(load="imuxsock")
»*.* @@logs.example.com:514
`),
      bad('etc/rsyslog.d/60-siem.conf', `
»action(type="omfwd"
       target="siem.example.com" port="514" protocol="tcp"
       queue.type="linkedList")
`),
      bad('etc/filebeat/filebeat.yml', `
filebeat.inputs:
  - type: filestream
    paths: [/var/log/auth.log]
»output.logstash:
  hosts: ["logs.example.com:5044"]
`),
      bad('scripts/run-shop.sh', `
#!/bin/sh
»docker run -d --log-driver=syslog --log-opt syslog-address=tcp://logs.example.com:514 registry.example.com/shop:5
`),
      bad('lab/prepare.ps1', `
Write-Host "Preparing image"
»auditpol /set /category:"Logon/Logoff" /success:disable /failure:disable
Restart-Computer
`),
      bad('Dockerfile', `
FROM debian:12
»RUN ln -sf /dev/null /var/log/auth.log
`),
    ],
    good: [
      good('etc/cron.d/lynis', `
0 4 * * * root lynis audit system > /var/log/audit-report.txt
`),
      good('config/db.properties', `
db.host=db.example.com
useSSL=false
`),
      good('fluent-bit.conf', `
[OUTPUT]
    Name   es
    Match  *
    Host   127.0.0.1
    Port   9200
    tls    Off
`),
      good('config/app.yaml', `
backup:
  schedule: "0 3 * * *"
  retentionDays: 3
logging:
  level: info
`),
      good('filebeat/filebeat.yml', `
filebeat.inputs:
  - type: filestream
    paths: [/var/log/*.log]
output.elasticsearch:
  hosts: ["elasticsearch:9200"]
`),
      good('packer/scripts/cleanup.sh', `
#!/bin/bash
set -e
apt-get -y autoremove
journalctl --rotate
journalctl --vacuum-time=1s
rm -f /etc/ssh/ssh_host_*
`),
      good('scripts/journal-care.sh', `
#!/bin/sh
# keep half a year of the journal
journalctl --vacuum-time=6M
`),
      good('nxlog.conf', `
<Output out>
    Module  om_tcp
    Host    127.0.0.1
    Port    1514
</Output>
`),
      good('etc/cron.d/logs', `
0 4 * * 0 root rm -f /var/log/*.gz
`),
      good('uninstall.ps1', `
Stop-Service ExampleBackup
Remove-EventLog -Source "Example Backup"
`),
      good('baseline.ps1', `
auditpol /set /subcategory:"Process Creation" /success:enable /failure:disable
`),
      good('filebeat.yml', `
output.elasticsearch:
  hosts: ["es.example.com:9200"]
  protocol: "https"
  username: "writer"
`),
      good('etc/logrotate.d/myapp', `
/var/log/myapp/app.log {
    size 100M
    rotate 1
    compress
    missingok
}
`),
      good('loki.yaml', `
limits_config:
  retention_period: 0h
compactor:
  retention_enabled: false
`),
      good('etc/systemd/journald.conf', `
[Journal]
Storage=persistent
SystemMaxUse=2G
MaxRetentionSec=0
`),
      good('etc/cron.daily/tidy', `
#!/bin/sh
find /tmp -mtime +7 -delete
truncate -s 0 /srv/shop/cache.db
journalctl --vacuum-time=180d
`),
      good('roles/logs/tasks/main.yml', `
- name: log group
  amazon.aws.cloudwatchlogs_log_group:
    log_group_name: /shop/api
    region: us-west-2
    retention: 365
- name: keep the log
  community.general.ini_file:
    path: /etc/systemd/journald.conf
    section: Journal
    option: Storage
    value: persistent
- name: copies of the shop
  shop.backup.plan:
    retention: 3
    folder: /srv/backup
`),
      good('shop/logs.py', `
import logging.handlers

handler = logging.handlers.SysLogHandler(address="/dev/log")
logging.getLogger("shop").addHandler(handler)
`),
      good('fluent-bit.conf', `
[OUTPUT]
    Name   es
    Match  *
    Host   search.example.com
    Port   9200
    tls    On
`),
      good('infra/logs.tf', `
resource "aws_cloudwatch_log_group" "api" {
  name              = "/shop/api"
  retention_in_days = 365
}
`),
      good('etc/systemd/journald.conf', `
[Journal]
Storage=persistent
SystemMaxUse=500M
MaxRetentionSec=1year
`),
      good('etc/systemd/coredump.conf', `
[Coredump]
Storage=none
`),
      good('etc/rsyslog.d/50-forward.conf', `
global(DefaultNetstreamDriver="gtls" DefaultNetstreamDriverCAFile="/etc/ssl/siem-ca.pem")
action(type="omfwd" target="siem.example.com" port="6514" protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name")
*.* @127.0.0.1:514
`),
      good('etc/filebeat/filebeat.yml', `
output.logstash:
  hosts: ["logs.example.com:5044"]
  ssl:
    certificate_authorities: ["/etc/ssl/siem-ca.pem"]
`),
      good('CODEOWNERS', `
*.js @example/web
*.conf @example/ops
`),
      good('etc/logrotate.d/shop', `
/var/log/shop/*.log {
  weekly
  rotate 52
  compress
}
`),
    ],
  },

  'colosseum-u-002': { // Security Onion
    bad: [
      bad('etc/suricata/disable.conf', `
# too loud on this network
»re:.*
`),
      bad('k8s/search.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: search
spec:
  template:
    spec:
      containers:
        - name: search
          image: registry.example.com/elasticsearch:8.15
          env:
            - name: discovery.type
              value: single-node
            - name: xpack.security.enabled
»              value: "false"
`),
      bad('config/elasticsearch.yml', `
cluster.name: records
xpack.security.enabled: true
»xpack.security.http.ssl.enabled: false
network.host: 0.0.0.0
`),
      bad('config/node2.yml', `
xpack.security.enabled: true
xpack.security.transport.ssl:
»  enabled: false
`),
      bad('docker-compose.yml', `
services:
  elasticsearch:
    image: registry.example.com/elasticsearch:8.17
    environment:
      - discovery.type=single-node
»      - xpack.security.enabled=false
    ports: ["9200:9200"]
`),
      bad('etc/opensearch/opensearch.yml', `
cluster.name: watch
network.host: 0.0.0.0
»plugins.security.disabled: true
`),
      bad('etc/grafana/grafana.ini', `
[auth.anonymous]
»enabled = true
org_role = Admin
`),
      bad('etc/suricata/suricata.yaml', `
vars:
  address-groups:
»    HOME_NET: "any"
    EXTERNAL_NET: "any"
nfq:
  mode: accept
`),
      bad('etc/zeek/networks.cfg', `
# networks that are ours
»0.0.0.0/0    everything
`),
      bad('etc/suricata/inline.yaml', `
nfq:
  mode: accept
  batchcount: 20
»  fail-open: yes
`),
      bad('pillar/sensor.sls.yaml', `
»suricata:
  enabled: False
zeek:
  enabled: True
`),
      bad('etc/ossec/ossec.conf', `
<ossec_config>
»  <syscheck>
    <disabled>yes</disabled>
    <frequency>43200</frequency>
  </syscheck>
</ossec_config>
`),
    ],
    good: [
      good('.github/workflows/test.yml', `
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      GF_AUTH_ANONYMOUS_ENABLED: "true"
    steps:
      - run: make test
`),
      good('.github/workflows/test.yml', `
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      elasticsearch:
        image: elasticsearch:8.15.0
        env:
          discovery.type: single-node
          xpack.security.enabled: false
        ports:
          - 9200:9200
`),
      good('src/test/java/com/example/SearchIT.java', `
class SearchIT {
  static ElasticsearchContainer es = new ElasticsearchContainer("docker.elastic.co/elasticsearch/elasticsearch:8.15.0")
      .withEnv("xpack.security.enabled", "false");
}
`),
      good('etc/suricata/disable.conf', `
# one rule that is wrong for this network
2019401
group:emerging-games.rules
`),
      good('k8s/search.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: search
spec:
  template:
    spec:
      containers:
        - name: search
          image: registry.example.com/elasticsearch:8.15
          env:
            - name: discovery.type
              value: single-node
            - name: xpack.security.enabled
              value: "true"
`),
      good('config/elasticsearch.yml', `
cluster.name: records
xpack.security.enabled: true
xpack.security.http.ssl:
  enabled: true
  keystore.path: certs/http.p12
`),
      good('docker-compose.yml', `
services:
  elasticsearch:
    image: registry.example.com/elasticsearch:8.17
    environment:
      - xpack.security.enabled=true
      - ELASTIC_PASSWORD_FILE=/run/secrets/elastic
`),
      good('etc/grafana/grafana.ini', `
[auth.anonymous]
enabled = false
[auth.ldap]
enabled = true
`),
      good('etc/suricata/suricata.yaml', `
vars:
  address-groups:
    HOME_NET: "[10.20.0.0/16,192.0.2.0/24]"
    EXTERNAL_NET: "!$HOME_NET"
nfq:
  fail-open: no
`),
      good('etc/suricata/rules/local.rules', `
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"Outgoing test"; sid:1000001; rev:1;)
`),
      good('etc/zeek/networks.cfg', `
10.20.0.0/16    office
192.0.2.0/24    servers
`),
    ],
  },

  'colosseum-v-006': { // CHIPSEC
    bad: [
      bad('.config', `
CONFIG_DEVMEM=y
»# CONFIG_STRICT_DEVMEM is not set
`),
      bad('infra/vm.tf', `
resource "google_compute_instance" "web" {
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
»    enable_integrity_monitoring = false
  }
}
`),
      bad('scripts/flash.sh', `
#!/bin/sh
»fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img
fastboot flash boot boot.img
`),
      bad('infra/vm.tf', `
resource "google_compute_instance" "shop" {
  name = "shop"
  shielded_instance_config {
»    enable_secure_boot = false
    enable_vtpm        = true
  }
}
`),
      bad('lab/new-vm.ps1', `
New-VM -Name shop -Generation 2 -MemoryStartupBytes 4GB
»Set-VMFirmware -VMName shop -EnableSecureBoot Off
`),
      bad('libvirt/shop.xml', `
<domain type="kvm">
  <os firmware="efi">
»    <loader secure="no"/>
  </os>
</domain>
`),
      bad('boot/grub/custom.cfg', `
»set check_signatures=no
menuentry "Shop" { linux /vmlinuz root=/dev/sda1 }
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=2
»GRUB_CMDLINE_LINUX_DEFAULT="quiet iomem=relaxed msr.allow_writes=on"
`),
      bad('scripts/flash-bios.sh', `
#!/bin/bash
»flashrom -p internal --wp-disable
flashrom -p internal -w bios.bin
`),
      bad('etc/fwupd/fwupd.conf', `
[fwupd]
»OnlyTrusted=false
`),
    ],
    good: [
      good('tests/vm.yaml', `
vm:
  secure_boot: false
`),
      good('launch.py', `
def launch(self, image, secure_boot=False, vtpm=False):
    return self._run(image)
`),
      good('update.sh', `
fwupdmgr refresh --force
fwupdmgr get-updates
fwupdmgr update
`),
      good('infra/vm.tf', `
resource "google_compute_instance" "web" {
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
}
`),
      good('infra/vm.tf', `
resource "google_compute_instance" "shop" {
  name = "shop"
  shielded_instance_config {
    enable_secure_boot = true
    enable_vtpm        = true
  }
}
`),
      good('libvirt/shop.xml', `
<domain type="kvm">
  <os firmware="efi">
    <loader secure="yes"/>
    <firmware><feature enabled="yes" name="secure-boot"/></firmware>
  </os>
</domain>
`),
      good('etc/default/grub', `
GRUB_CMDLINE_LINUX_DEFAULT="quiet iomem=strict"
`),
      good('etc/fwupd/fwupd.conf', `
[fwupd]
OnlyTrusted=true
`),
      good('scripts/flash-bios.sh', `
#!/bin/bash
flashrom -p internal --wp-status
flashrom -p internal -r backup.bin
`),
    ],
  },

  'colosseum-v-015': { // Volatility 3
    bad: [
      bad('cmd/api/main.go', `
package main
import "github.com/gin-contrib/pprof"
import "github.com/gin-gonic/gin"
func main() {
	r := gin.Default()
	r.GET("/", home)
»	pprof.Register(r)
	r.Run(":8080")
}
`),
      bad('src/api.c', `
int call(void) {
    char access_token[256];
    load(access_token);
    send_it(access_token);
»    memset(access_token, 0, sizeof(access_token));
    return 0;
}
`),
      bad('src/box.c', `
#include <openssl/evp.h>
int seal(const char *in) {
    unsigned char key[32];
    derive(key);
    aes_encrypt(key, in);
»    memset(key, 0, sizeof(key));
    return 0;
}
`),
      bad('all.yml', `
- sysctl:
    name: kernel.core_pattern
»    value: /tmp/core.%e
`),
      bad('all.yml', `
sysctl:
  - name: kernel.sysrq
    value: 0
  - name: fs.suid_dumpable
»    value: 1
`),
      bad('k8s/orders.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
spec:
  template:
    spec:
      containers:
        - name: orders
          image: registry.example.com/orders:3
          env:
            - name: SERVER_PORT
              value: "8080"
            - name: MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE
»              value: "*"
`),
      bad('k8s/api.yaml', `
        env:
        - name: DOTNET_DbgEnableMiniDump
          value: "1"
        - name: DOTNET_DbgMiniDumpName
»          value: /tmp/coredump.%p
`),
      bad('src/unlock.c', `
#include <stdio.h>

int unlock(void) {
»    char passphrase[256];
    if (!fgets(passphrase, sizeof(passphrase), stdin)) return -1;
    return open_store(passphrase);
}
`),
      bad('systemd/vault.service', `
[Service]
User=vault
»LimitCORE=infinity
ExecStart=/usr/local/bin/vault server -config=/etc/vault.d
`),
      bad('etc/sysctl.d/50-debug.conf', `
»kernel.core_pattern = /tmp/core.%e.%p
kernel.panic = 10
`),
      bad('scripts/debug-setuid.sh', `
#!/bin/sh
»echo 1 > /proc/sys/fs/suid_dumpable
`),
      bad('src/main/resources/application.properties', `
server.port=8080
»management.endpoints.web.exposure.include=health,heapdump
`),
      bad('src/main/resources/application.yml', `
management:
  endpoints:
    web:
      exposure:
»        include: "*"
`),
      bad('cmd/server/main.go', `
package main

import (
	"log"
	"net/http"
	_ "net/http/pprof"
)

func main() {
»	log.Fatal(http.ListenAndServe(":6060", nil))
}
`),
      bad('etc/fstab', `
UUID=0a1b2c3d-0001 /     ext4 errors=remount-ro 0 1
»UUID=0a1b2c3d-0002 none  swap sw 0 0
`),
      bad('src/login.c', `
#include <string.h>

int check_login(const char *user) {
    char password[128];
    read_password(password, sizeof(password));
    int ok = verify(user, password);
»    memset(password, 0, sizeof(password));
    return ok;
}
`),
    ],
    good: [
      good('cmd/api/main.go', `
package main
import "net/http"
func main() {
	http.ListenAndServe(":8080", nil)
}
`),
      good('cmd/api/main.go', `
package main
import (
	"net/http"
	_ "net/http/pprof"
)
func main() {
	go http.ListenAndServe("127.0.0.1:6060", nil)
	http.ListenAndServe(":8080", router())
}
`),
      good('src/conf.c', `
static char password_file[4096];
int load(void) {
    snprintf(password_file, sizeof password_file, "%s/users", dir);
    return open_it(password_file);
}
`),
      good('src/shell.c', `
void prompt(void) {
    char pwd[1024];
    if (getcwd(pwd, sizeof(pwd)) != NULL)
        printf("%s$ ", pwd);
}
`),
      good('src/rng.c', `
void rng_init(uint32_t *seed) {
    memset(seed, 0, 16);
}
`),
      good('src/lexer.c', `
static char token[256];
static void next_word(void) {
    n = 0;
    memset(token, 0, sizeof(token));
}
`),
      good('src/main/resources/application.properties', `
management.server.port=8081
management.server.address=127.0.0.1
management.endpoints.web.exposure.include=*
`),
      good('src/session.c', `
int session_reset(struct session *s)
{
	memset(s->master_key, 0, sizeof(s->master_key));
	return 0;
}
`),
      good('application.yml', `
management:
  endpoints:
    web:
      exposure:
        include: "*"
        exclude: "env,heapdump"
`),
      good('group_vars/all.yml', `
sysctl:
  - name: fs.suid_dumpable
    value: 0
  - name: fs.protected_hardlinks
    value: 1
  - name: fs.protected_symlinks
    value: 1
`),
      good('k8s/orders.yaml', `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
spec:
  template:
    spec:
      containers:
        - name: orders
          image: registry.example.com/orders:3
          env:
            - name: SERVER_PORT
              value: "8080"
            - name: MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE
              value: "health"
`),
      good('k8s/api.yaml', `
        env:
        - name: DOTNET_DbgEnableMiniDump
          value: "1"
        - name: DOTNET_DbgMiniDumpName
          value: /dumps/coredump.%p
`),
      good('systemd/vault.service', `
[Service]
User=vault
LimitCORE=0
ExecStart=/usr/local/bin/vault server -config=/etc/vault.d
`),
      good('etc/sysctl.d/50-coredump.conf', `
kernel.core_pattern = |/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h
fs.suid_dumpable = 2
`),
      good('src/main/resources/application.yml', `
management:
  endpoints:
    web:
      exposure:
        include: "health,info"
`),
      good('cmd/server/main.go', `
package main

import (
	"log"
	"net/http"
	_ "net/http/pprof"
)

func main() {
	go func() { log.Println(http.ListenAndServe("127.0.0.1:6060", nil)) }()
	run()
}
`),
      good('etc/fstab', `
UUID=0a1b2c3d-0001 /     ext4 errors=remount-ro 0 1
/dev/mapper/swap1  none  swap sw 0 0
`),
      good('src/login.c', `
#include <string.h>

int check_login(const char *user) {
    char password[128];
    memset(password, 0, sizeof(password));
    read_password(password, sizeof(password));
    int ok = verify(user, password);
    explicit_bzero(password, sizeof(password));
    return ok;
}
`),
    ],
  },

  'colosseum-v-019': { // GPU memory research
    bad: [
      bad('src/a.py', `
import torch
»x = torch.empty(n, device="cuda")
print(x.cpu())
`),
      bad('src/peek.cpp', `
void peek(char *out, size_t n) {
    char *d;
»    cudaMalloc(&d, n);
    cudaMemcpy(out, d, n, cudaMemcpyDeviceToHost);
    cudaFree(d);
}
`),
      bad('src/crack.cpp', `
void done() {
»    cudaFree(d_passwords);
}
`),
      bad('src/aes_gpu.cpp', `
void encrypt(const uint8_t *key, const uint8_t *in, uint8_t *out, size_t n) {
    uint8_t *d_key = nullptr;
    cudaMalloc(&d_key, 32);
    cudaMemcpy(d_key, key, 32, cudaMemcpyHostToDevice);
    run_kernel(d_key, in, out, n);
»    cudaFree(d_key);
}
`),
      bad('etc/nvidia-container-runtime/config.toml', `
»accept-nvidia-visible-devices-envvar-when-unprivileged = true
`),
      bad('roles/train/tasks/main.yml', `
- name: training
  community.docker.docker_container:
    name: train
    image: registry.example.com/train:2
»    gpus: all
`),
      bad('scripts/train.sh', `
#!/bin/sh
»docker run --rm --gpus all \\
  -v "$PWD:/work" \\
  registry.example.com/train:1 python train.py
`),
      bad('compose.yaml', `
services:
  train:
    image: registry.example.com/train:1
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
»              count: all
              capabilities: [gpu]
`),
      bad('gpu-operator/time-slicing.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: time-slicing-config
data:
  any: |-
    version: v1
    sharing:
»      timeSlicing:
        resources:
          - name: nvidia.com/gpu
            replicas: 4
`),
      bad('infra/gpu-pool.tf', `
guest_accelerator {
  type  = "nvidia-l4"
  count = 1
  gpu_sharing_config {
»    gpu_sharing_strategy       = "TIME_SHARING"
    max_shared_clients_per_gpu = 8
  }
}
`),
      bad('k8s/render.yaml', `
spec:
  containers:
    - name: render
      image: registry.example.com/render:2
      env:
        - name: NVIDIA_VISIBLE_DEVICES
»          value: "all"
`),
      bad('etc/modprobe.d/nvidia.conf', `
# a little faster
»options nvidia NVreg_UsePageAttributeTable=1 NVreg_InitializeSystemMemoryAllocations=0
`),
      bad('src/pipeline.rs', `
let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
    label: Some("blur"),
    compilation_options: wgpu::PipelineCompilationOptions {
        constants: &[],
»        zero_initialize_workgroup_memory: false,
    },
    ..desc
});
`),
      bad('src/aes_gpu.cpp', `
void encrypt(const uint8_t *key, const uint8_t *in, uint8_t *out, size_t n) {
    uint8_t *d_key = nullptr;
    cudaMalloc(&d_key, 32);
    cudaMemcpy(d_key, key, 32, cudaMemcpyHostToDevice);
    run_kernel(d_key, in, out, n);
»    cudaFree(d_key);
}
`),
    ],
    good: [
      good('src/scale.cpp', `
void scale(const float *in, float *out, size_t n) {
    float *d_x;
    cudaMalloc(&d_x, n * sizeof(float));
    cudaMemcpy(d_x, in, n * sizeof(float), cudaMemcpyHostToDevice);
    kernel(d_x, n);
    cudaMemcpy(out, d_x, n * sizeof(float), cudaMemcpyDeviceToHost);
    cudaFree(d_x);
}
`),
      good('src/radix_sort.c', `
void sort_done(void) {
  cudaFree(keys);
  cudaFree(values);
}
`),
      good('convert.py', `
import torch
out = torch.empty(shape)
out.numpy()[:] = values
`),
      good('setup.sh', `
nvidia-smi -i 0 -mig 0
python train.py
`),
      good('roles/train/tasks/main.yml', `
- name: training
  community.docker.docker_container:
    name: train
    image: registry.example.com/train:2
    gpus: "device=0"
`),
      good('scripts/train.sh', `
#!/bin/sh
docker run --rm --gpus '"device=0"' \\
  -v "$PWD:/work" \\
  registry.example.com/train:1 python train.py
`),
      good('gpu-operator/mig.yaml', `
version: v1
flags:
  migStrategy: mixed
resources:
  gpus:
    - pattern: "*"
      name: nvidia.com/gpu
`),
      good('k8s/render.yaml', `
spec:
  containers:
    - name: render
      image: registry.example.com/render:2
      resources:
        limits:
          nvidia.com/gpu: 1
`),
      good('etc/modprobe.d/nvidia.conf', `
options nvidia NVreg_InitializeSystemMemoryAllocations=1 NVreg_PreserveVideoMemoryAllocations=1
`),
      good('src/aes_gpu.cpp', `
void encrypt(const uint8_t *key, const uint8_t *in, uint8_t *out, size_t n) {
    uint8_t *d_key = nullptr;
    cudaMalloc(&d_key, 32);
    cudaMemcpy(d_key, key, 32, cudaMemcpyHostToDevice);
    run_kernel(d_key, in, out, n);
    cudaMemset(d_key, 0, 32);
    cudaFree(d_key);
}
`),
    ],
  },

  'colosseum-t-007': { // PCILeech
    bad: [
      bad('.config', `
CONFIG_PCI=y
»# CONFIG_AMD_IOMMU is not set
# CONFIG_INTEL_IOMMU is not set
`),
      bad('kernel/build.config', `
CONFIG_PCI=y
CONFIG_IOMMU_SUPPORT=y
»CONFIG_IOMMU_DEFAULT_PASSTHROUGH=y
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=5
»GRUB_CMDLINE_LINUX="quiet intel_iommu=off"
`),
      bad('etc/modprobe.d/vfio.conf', `
»options vfio enable_unsafe_noiommu_mode=1
options vfio-pci ids=10de:1b80
`),
      bad('scripts/dpdk-setup.sh', `
#!/bin/bash
modprobe vfio-pci
»echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
`),
      bad('etc/udev/rules.d/99-thunderbolt.rules', `
»ACTION=="add", SUBSYSTEM=="thunderbolt", ATTR{authorized}=="0", ATTR{authorized}="1"
`),
      bad('bios/laptop.ini', `
SecureBoot=Enabled
»ThunderboltSecurityLevel=NoSecurity
`),
      bad('EFI/OC/config.plist', `
<plist version="1.0">
<dict>
  <key>Quirks</key>
  <dict>
»    <key>DisableIoMapper</key>
    <true/>
  </dict>
</dict>
</plist>
`),
      bad('policy/devices.reg', `
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel DMA Protection]
»"DeviceEnumerationPolicy"=dword:00000002
`),
    ],
    good: [
      good('node.bu', `
variant: fcos
kernel_arguments:
  should_not_exist:
    - intel_iommu=off
`),
      good('fix.sh', `
grubby --update-kernel=ALL --remove-args="mitigations=off selinux=0 audit=0 intel_iommu=off module.sig_enforce=0"
`),
      good('install.sh', `
#!/bin/sh
check() {
  local iommu=0
  [ -d /sys/class/iommu ] && iommu=1
  echo "$iommu"
}
`),
      good('etc/udev/rules.d/99-dock.rules', `
ACTION=="add", SUBSYSTEM=="thunderbolt", ATTR{unique_id}=="d8030000-0000-6508-2375-000000000000", ATTR{authorized}=="0", ATTR{authorized}="1"
`),
      good('approve.sh', `
# approve my own dock
echo 1 > /sys/bus/thunderbolt/devices/0-1/authorized
`),
      good('kernel.config', `
CONFIG_IOMMU_SUPPORT=y
CONFIG_INTEL_IOMMU=y
CONFIG_INTEL_IOMMU_DEFAULT_ON=y
# CONFIG_AMD_IOMMU is not set
`),
      good('kernel/build.config', `
CONFIG_PCI=y
CONFIG_IOMMU_SUPPORT=y
CONFIG_INTEL_IOMMU=y
# CONFIG_IOMMU_DEFAULT_PASSTHROUGH is not set
`),
      good('etc/default/grub', `
GRUB_CMDLINE_LINUX="quiet intel_iommu=on iommu.strict=1"
`),
      good('etc/modprobe.d/vfio.conf', `
options vfio-pci ids=10de:1b80
softdep nvidia pre: vfio-pci
`),
      good('etc/udev/rules.d/99-thunderbolt.rules', `
ACTION=="add", SUBSYSTEM=="thunderbolt", ATTRS{iommu_dma_protection}=="1", ATTR{authorized}=="0", ATTR{authorized}="1"
`),
      good('EFI/OC/config.plist', `
<plist version="1.0">
<dict>
  <key>DisableIoMapper</key>
  <false/>
  <key>DisableRtcChecksum</key>
  <true/>
</dict>
</plist>
`),
    ],
  },

  'colosseum-t-018': { // rowhammer-test, TRRespass
    bad: [
      bad('config.ign', `
{
  "ignition": { "version": "3.4.0" },
  "kernelArguments": {
    "shouldExist": [
»      "mitigations=off"
    ],
    "shouldNotExist": [
      "nosmt"
    ]
  }
}
`),
      bad('scripts/tune.sh', `
#!/bin/sh
»rpm-ostree kargs --append=mitigations=off
`),
      bad('x.bat', `
»reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management" /v FeatureSettingsOverride /t REG_DWORD /d 3 /f
`),
      bad('x.bat', `
»bcdedit /set {current} nx AlwaysOff
`),
      bad('all.yml', `
sysctl:
  - name: net.ipv4.ip_forward
    value: 1
  - name: kernel.randomize_va_space
»    value: 0
`),
      bad('etc/default/grub', `
»GRUB_CMDLINE_LINUX="quiet nokaslr"
`),
      bad('kernel/build.config', `
CONFIG_X86_64=y
»# CONFIG_MITIGATION_PAGE_TABLE_ISOLATION is not set
`),
      bad('vm/win11.vmx', `
firmware = "efi"
memsize = "8192"
»ulm.disableMitigations = "TRUE"
`),
      bad('etc/default/grub', `
GRUB_TIMEOUT=1
»GRUB_CMDLINE_LINUX_DEFAULT="quiet splash mitigations=off"
`),
      bad('install/ks.cfg', `
timezone UTC
»bootloader --location=mbr --append="nopti nospectre_v2 spec_store_bypass_disable=off"
`),
      bad('tuning/speed.reg', `
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management]
»"FeatureSettingsOverride"=dword:00000003
"FeatureSettingsOverrideMask"=dword:00000003
`),
      bad('scripts/host-setup.sh', `
#!/bin/bash
# fit more guests on one host
»echo 1 > /sys/kernel/mm/ksm/run
virsh start shop
`),
      bad('etc/sysctl.d/70-legacy.conf', `
»kernel.randomize_va_space = 0
`),
      bad('Makefile', `
bench:
»	setarch $(shell uname -m) -R ./bench --rounds 100
`),
      bad('etc/default/grub.d/hpc.cfg', `
»GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX mce=ignore_ce"
`),
    ],
    good: [
      good('config.ign', `
{
  "ignition": { "version": "3.4.0" },
  "kernelArguments": {
    "shouldExist": ["quiet"],
    "shouldNotExist": [
      "nosmt",
      "mitigations=off"
    ]
  }
}
`),
      good('scripts/tune.sh', `
#!/bin/sh
rpm-ostree kargs --delete=mitigations=off
rpm-ostree kargs --delete-if-present=nokaslr
grubby --update-kernel=ALL --remove-args="mitigations=off mce=off"
`),
      good('fix.sh', `
grubby --update-kernel=ALL --remove-args="mitigations=off selinux=0 audit=0 intel_iommu=off module.sig_enforce=0"
`),
      good('group_vars/all.yml', `
sysctl:
  - name: kernel.randomize_va_space
    value: 2
  - name: net.ipv4.ip_forward
    value: 0
`),
      good('harden.bat', `
reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management" /v FeatureSettingsOverride /t REG_DWORD /d 0 /f
reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management" /v FeatureSettingsOverrideMask /t REG_DWORD /d 3 /f
`),
      good('kernel/build.config', `
CONFIG_X86_64=y
CONFIG_CPU_MITIGATIONS=y
CONFIG_MITIGATION_PAGE_TABLE_ISOLATION=y
`),
      good('vm/win11.vmx', `
firmware = "efi"
memsize = "8192"
`),
      good('etc/default/grub', `
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash mitigations=auto,nosmt"
`),
      good('scripts/host-setup.sh', `
#!/bin/bash
echo 0 > /sys/kernel/mm/ksm/run
systemctl disable --now ksmtuned
virsh start shop
`),
      good('etc/sysctl.d/70-legacy.conf', `
kernel.randomize_va_space = 2
`),
    ],
  },

  'colosseum-d-042': { // SSH-Snake
    bad: [
      bad('src/run.py', `
import asyncssh
async def go():
»    async with asyncssh.connect("a.example.com", known_hosts=None) as c:
        await c.run("uptime")
`),
      bad('roles/deploy/tasks/pair.yml', `
- name: keys for the other servers
  ansible.builtin.copy:
    src: "files/{{ item }}"
    dest: "/home/deploy/.ssh/{{ item }}"
    mode: '0600'
  loop:
    - id_ed25519.pub
»    - id_ed25519
`),
      bad('scripts/keys.sh', `
#!/bin/sh
ssh-keygen -t ed25519 -f /srv/deploy/id_ed25519
»chmod 644 /srv/deploy/id_ed25519
`),
      bad('roles/web/tasks/code.yml', `
- name: get the code
  ansible.builtin.git:
    repo: git@git.example.com:shop/web.git
    dest: /srv/web
»    accept_hostkey: true
`),
      bad('roles/deploy/tasks/key.yml', `
- name: key for the deploy account
  community.crypto.openssh_keypair:
    path: /home/deploy/.ssh/id_ed25519
    type: ed25519
»    passphrase: ''
`),
      bad('ecs/deployer.json', `
{
  "family": "deployer",
  "containerDefinitions": [
    {
      "name": "deployer",
      "image": "registry.example.com/deployer:2",
      "environment": [
»        { "name": "ANSIBLE_HOST_KEY_CHECKING", "value": "False" }
      ]
    }
  ]
}
`),
      bad('deploy/ssh.go', `
package deploy

func config(signer ssh.Signer) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: "deploy",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
»		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return nil
		},
	}
}
`),
      bad('scripts/deploy.js', `
const { Client } = require('ssh2');
const conn = new Client();
»conn.connect({
  host: 'web.example.com',
  username: 'deploy',
  privateKey: readFileSync(keyPath),
});
`),
      bad('.github/workflows/deploy.yml', `
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
»      - uses: appleboy/ssh-action@v1
        with:
          host: \${{ secrets.HOST }}
          username: deploy
          key: \${{ secrets.SSH_KEY }}
          script: ./restart.sh
`),
      bad('compose.yaml', `
services:
  worker:
    image: registry.example.com/worker:1
    volumes:
»      - ~/.ssh:/root/.ssh:ro
`),
      bad('sync/orders.py', `
import pysftp

cnopts = pysftp.CnOpts()
»cnopts.hostkeys = None
with pysftp.Connection("sftp.example.com", username="shop", password=pw, cnopts=cnopts) as sftp:
    sftp.put("orders.csv")
`),
      bad('scripts/restart.sh', `
#!/bin/sh
»ssh -oStrictHostKeyChecking=no deploy@web.example.com "systemctl restart shop"
`),
      bad('roles/deploy/tasks/main.yml', `
- name: key for the other servers
  ansible.builtin.copy:
    src: files/id_ed25519
»    dest: /home/deploy/.ssh/id_ed25519
    owner: deploy
    mode: "0600"
`),
      bad('infra/bastion.tf', `
resource "aws_instance" "bastion" {
  provisioner "file" {
    source      = "keys/id_rsa"
»    destination = "/home/ubuntu/.ssh/id_rsa"
  }
}
`),
      bad('scripts/new-server.sh', `
#!/bin/sh
HOST=$1
»scp -P 2222 ~/.ssh/id_rsa deploy@$HOST:.ssh/id_rsa
`),
      bad('home/.ssh/config', `
Host *.example.com
  User deploy
»  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
`),
      bad('ansible.cfg', `
[defaults]
inventory = hosts.ini
»host_key_checking = False
`),
      bad('tools/remote.py', `
import paramiko

def connect(host, user, key):
    client = paramiko.SSHClient()
»    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username=user, key_filename=key)
    return client
`),
      bad('scripts/make-key.sh', `
#!/bin/bash
»ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id deploy@web.example.com
`),
      bad('scripts/join.sh', `
#!/bin/sh
»cat keys/ops.pub >> /root/.ssh/authorized_keys
`),
      bad('roles/access/tasks/main.yml', `
- name: operators may sign in
  ansible.posix.authorized_key:
»    user: root
    key: "{{ lookup('file', 'keys/ops.pub') }}"
`),
    ],
    good: [
      good('src/ssh.py', `
class Conn:
    def __init__(self):
        self.known_hosts = None
        self.load()
`),
      good('tasks/main.yml', `
- name: Remove the old key
  ansible.posix.authorized_key:
    user: root
    key: "{{ old_key }}"
    state: absent
`),
      good('.github/workflows/deploy.yml', `
jobs:
  deploy:
    steps:
      - uses: appleboy/ssh-action@v1
        with:
          host: \${{ secrets.HOST }}
          username: deploy
          key: \${{ secrets.KEY }}
          script: |
            cd /srv/app
            git pull
            docker compose pull
            docker compose up -d
            docker image prune -f
            docker compose ps
            echo 1
            echo 2
            echo 3
            echo 4
            echo 5
            echo 6
          fingerprint: \${{ secrets.FINGERPRINT }}
`),
      good('Sftp.cs', `
client.HostKeyReceived += (sender, e) =>
{
    if (e.FingerPrintSHA256 == expected)
    {
        e.CanTrust = true;
    }
    else
    {
        e.CanTrust = false;
    }
};
client.Connect();
`),
      good('fix.sh', `
sed -i 's/StrictHostKeyChecking no/StrictHostKeyChecking yes/' ~/.ssh/config
`),
      good('fix.sh', `
ssh-keygen -p -P "" -N "$NEW_PASSPHRASE" -f ~/.ssh/id_ed25519
`),
      good('audit.sh', `
if ssh-keygen -y -P "" -f ~/.ssh/id_ed25519 >/dev/null 2>&1; then
  echo "this key has no password"
fi
`),
      good('tasks/main.yml', `
- name: Make a key on this machine
  community.crypto.openssh_keypair:
    path: /home/deploy/.ssh/id_ed25519
    type: ed25519
- name: Settings
  ansible.builtin.copy:
    src: app.conf
    dest: /etc/app.conf
`),
      good('roles/deploy/tasks/pair.yml', `
- name: public keys
  ansible.builtin.copy:
    src: "files/{{ item }}"
    dest: "/home/deploy/.ssh/{{ item }}"
  loop:
    - id_ed25519.pub
    - known_hosts
`),
      good('scripts/keys.sh', `
#!/bin/sh
ssh-keygen -t ed25519 -f /srv/deploy/id_ed25519
chmod 600 /srv/deploy/id_ed25519
chmod 644 /srv/deploy/id_ed25519.pub
`),
      good('roles/web/tasks/code.yml', `
- name: get the code
  ansible.builtin.git:
    repo: git@git.example.com:shop/web.git
    dest: /srv/web
    accept_newhostkey: true
- name: account with a key
  ansible.builtin.user:
    name: deploy
    generate_ssh_key: true
    ssh_key_passphrase: "{{ vault_key_passphrase }}"
`),
      good('ecs/deployer.json', `
{
  "family": "deployer",
  "containerDefinitions": [
    {
      "name": "deployer",
      "image": "registry.example.com/deployer:2",
      "environment": [
        { "name": "ANSIBLE_HOST_KEY_CHECKING", "value": "True" }
      ]
    }
  ]
}
`),
      good('deploy/ssh.go', `
package deploy

func config(signer ssh.Signer, want ssh.PublicKey) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: "deploy",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), want.Marshal()) {
				return errors.New("another server answered")
			}
			return nil
		},
	}
}
`),
      good('scripts/deploy.js', `
const { Client } = require('ssh2');
const conn = new Client();
conn.connect({
  host: 'web.example.com',
  username: 'deploy',
  privateKey: readFileSync(keyPath),
  hostVerifier: (key) => timingSafeEqual(key, wanted),
});
`),
      good('.github/workflows/deploy.yml', `
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: appleboy/ssh-action@v1
        with:
          host: \${{ secrets.HOST }}
          username: deploy
          key: \${{ secrets.SSH_KEY }}
          fingerprint: \${{ secrets.HOST_FINGERPRINT }}
          script: ./restart.sh
`),
      good('compose.yaml', `
services:
  worker:
    image: registry.example.com/worker:1
    volumes:
      - ~/.ssh/known_hosts:/root/.ssh/known_hosts:ro
`),
      good('roles/deploy/tasks/main.yml', `
- name: public key only
  ansible.builtin.copy:
    src: files/id_ed25519.pub
    dest: /home/deploy/.ssh/id_ed25519.pub
- name: no private key left behind
  ansible.builtin.file:
    path: /home/deploy/.ssh/id_ed25519
    state: absent
- name: operators may sign in
  ansible.posix.authorized_key:
    user: deploy
    key: "{{ lookup('file', 'keys/ops.pub') }}"
`),
      good('scripts/new-server.sh', `
#!/bin/sh
scp -i ~/.ssh/id_rsa release.tgz deploy@$1:/srv/www/
ssh-copy-id -i ~/.ssh/id_rsa.pub deploy@$1
ssh -o StrictHostKeyChecking=accept-new deploy@$1 uptime
`),
      good('home/.ssh/config', `
Host *.example.com
  User deploy
  StrictHostKeyChecking yes
  IdentitiesOnly yes
`),
      good('tools/remote.py', `
import paramiko

def connect(host, user, key):
    client = paramiko.SSHClient()
    client.load_host_keys('/etc/shop/known_hosts')
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username=user, key_filename=key)
    return client
`),
      good('scripts/make-key.sh', `
#!/bin/bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519
ssh-keygen -q -N "" -t ed25519 -f /etc/ssh/ssh_host_ed25519_key
`),
    ],
  },

  'colosseum-d-043': { // ssh-agent-hijack
    bad: [
      bad('x.sh', `
»socat TCP-LISTEN:5555,fork UNIX-CONNECT:$SSH_AUTH_SOCK
`),
      bad('x.sh', `
»chmod 777 $SSH_AUTH_SOCK
`),
      bad('roles/jump/tasks/main.yml', `
- name: comfortable jumping
  ansible.builtin.blockinfile:
    path: /etc/ssh/ssh_config
    block: |
      Host *
        ServerAliveInterval 30
»        ForwardAgent yes
`),
      bad('ansible/inventory.ini', `
[web]
web1.example.com
[web:vars]
»ansible_ssh_common_args='-o ForwardAgent=yes'
`),
      bad('home/.ssh/config', `
Host *.example.com
  User deploy
»  ForwardAgent yes
`),
      bad('src/main/java/com/example/Tunnel.java', `
ChannelExec channel = (ChannelExec) session.openChannel("exec");
»channel.setAgentForwarding(true);
channel.setCommand("git pull");
`),
      bad('etc/ssh/sshd_config', `
Port 22
PermitRootLogin no
»AllowAgentForwarding yes
`),
      bad('home/.ssh/config', `
Host web
  HostName web.example.com

Host *
  ServerAliveInterval 30
»  ForwardAgent yes
`),
      bad('ansible.cfg', `
[ssh_connection]
pipelining = True
»ssh_args = -o ControlMaster=auto -o ForwardAgent=yes
`),
      bad('Vagrantfile', `
Vagrant.configure("2") do |config|
  config.vm.box = "debian/bookworm64"
»  config.ssh.forward_agent = true
end
`),
      bad('scripts/hop.sh', `
#!/bin/sh
»ssh -A deploy@bastion.example.com "ssh web1 uptime"
`),
      bad('docker-compose.yml', `
services:
  builder:
    image: registry.example.com/builder:2
    volumes:
»      - $SSH_AUTH_SOCK:/ssh-agent
    environment:
      SSH_AUTH_SOCK: /ssh-agent
`),
      bad('scripts/build.sh', `
#!/bin/bash
»docker run --rm -v "$SSH_AUTH_SOCK:/agent" -e SSH_AUTH_SOCK=/agent registry.example.com/builder:2 make
`),
      bad('scripts/share-agent.sh', `
#!/bin/bash
# the container user could not read it
»chmod 777 "$SSH_AUTH_SOCK"
`),
    ],
    good: [
      good('roles/jump/tasks/main.yml', `
- name: reach the shop servers
  ansible.builtin.blockinfile:
    path: /etc/ssh/ssh_config
    block: |
      Host *.shop.example.com
        ProxyJump bastion.example.com
        ForwardAgent no
`),
      good('home/.ssh/config', `
Host *.example.com
  User deploy
  ForwardAgent no
  ProxyJump bastion.example.com
`),
      good('etc/ssh/sshd_config', `
Port 22
PermitRootLogin no
AllowAgentForwarding no
`),
      good('home/.ssh/config', `
Host bastion
  HostName bastion.example.com
Host web
  ProxyJump bastion
Host *
  ForwardAgent no
`),
      good('ansible.cfg', `
[ssh_connection]
ssh_args = -o ControlMaster=auto -o ProxyJump=bastion.example.com
`),
      good('scripts/build.sh', `
#!/bin/bash
docker build --ssh default -t registry.example.com/shop:5 .
ssh -J bastion.example.com deploy@web1.example.com uptime
chmod 600 "$SSH_AUTH_SOCK"
`),
    ],
  },

  'colosseum-d-044': { // showmount, nfspy
    bad: [
      bad('lib/files-stack.ts', `
const sg = new ec2.SecurityGroup(this, 'Files', { vpc });
»sg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(2049), 'NFS');
`),
      bad('infra/nfs.py', `
ec2 = boto3.client("ec2")
ec2.authorize_security_group_ingress(
    GroupId=sg,
»    IpPermissions=[{"IpProtocol": "tcp", "FromPort": 2049, "ToPort": 2049, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
)
`),
      bad('etc/nftables.conf', `
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    ip saddr 10.0.4.0/24 tcp dport 2049 accept
»    tcp dport { 22, 2049 } accept
  }
}
`),
      bad('setup.sh', `
#!/bin/sh
»firewall-cmd --permanent --add-service=nfs
firewall-cmd --reload
`),
      bad('setup.sh', `
#!/bin/sh
»az network nsg rule create -g shop --nsg-name files -n nfs --priority 100 --access Allow --protocol Tcp --destination-port-ranges 2049 --source-address-prefixes '*'
`),
      bad('setup.sh', `
#!/bin/sh
»gcloud compute firewall-rules create allow-nfs --network default --allow tcp:2049,tcp:111
`),
      bad('docker/share.yml', `
services:
  nfs:
    image: registry.example.com/nfs-server:12
    environment:
      - SHARED_DIRECTORY=/data
»      - PERMITTED=*
`),
      bad('roles/storage/tasks/main.yml', `
- name: shared folder
  community.general.zfs:
    name: tank/team
    state: present
    extra_zfs_properties:
      compression: lz4
»      sharenfs: "on"
`),
      bad('infra/efs.tf', `
resource "aws_security_group_rule" "folder" {
  type        = "ingress"
»  from_port   = 2049
  to_port     = 2049
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`),
      bad('scripts/firewall.sh', `
#!/bin/sh
ufw allow ssh
»ufw allow 2049/tcp
ufw enable
`),
      bad('scripts/storage.sh', `
#!/bin/sh
zfs create tank/data
»zfs set sharenfs=on tank/data
`),
      bad('scripts/share.ps1', `
Install-WindowsFeature FS-NFS-Service
»New-NfsShare -Name data -Path D:\\data -Authentication Sys -AllowRootAccess $true -Permission ReadWrite
`),
      bad('etc/exports', `
# shared folders
»/srv/shop *(rw,sync,no_subtree_check)
/srv/docs 192.0.2.0/24(ro)
`),
      bad('scripts/setup-nfs.sh', `
#!/bin/bash
mkdir -p /srv/media
»echo "/srv/media 0.0.0.0/0(rw,sync)" | sudo tee -a /etc/exports
exportfs -ra
`),
      bad('nfs/etc/exports', `
»/srv/backup 192.0.2.10(rw,sync,no_root_squash)
`),
      bad('infra/share.tf', `
resource "aws_storagegateway_nfs_file_share" "shop" {
  client_list  = ["192.0.2.0/24"]
»  squash       = "NoSquash"
  gateway_arn  = aws_storagegateway_gateway.main.arn
}
`),
      bad('etc/exports.d/office.exports', `
»/srv/office 10.0.0.0/8(rw,sync,sec=sys)
`),
      bad('infra/filestore.tf', `
resource "google_filestore_instance" "shop" {
  file_shares {
    name = "shop"
    nfs_export_options {
»      ip_ranges   = ["0.0.0.0/0"]
      access_mode = "READ_WRITE"
    }
  }
}
`),
    ],
    good: [
      good('setup.sh', `
#!/bin/sh
az network nsg rule create -g shop --nsg-name web -n nfs-out --priority 100 --direction Outbound --access Allow --destination-port-ranges 2049
`),
      good('setup.sh', `
#!/bin/sh
aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 2049 --source-group "$APP_SG"
aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 443 --cidr 0.0.0.0/0
gcloud compute firewall-rules create allow-nfs --allow tcp:2049 --source-ranges 10.0.4.0/24
az network nsg rule create -g shop --nsg-name files -n nfs --priority 100 --destination-port-ranges 2049 --source-address-prefixes 10.0.4.0/24
firewall-cmd --permanent --zone=internal --add-service=nfs
firewall-cmd --permanent --remove-service=nfs
`),
      good('ganesha.conf', `
EXPORT {
  Export_Id = 1;
  Path = /srv;
  Access_Type = RO;
  Squash = Root_Squash;
  SecType = krb5p;
  CLIENT { Clients = *; }
}
`),
      good('nfs.go', `
switch squash {
case "no_root_squash":
	return errors.New("no_root_squash is not allowed here")
}
`),
      good('nfs.py', `
SQUASH_CHOICES = ("root_squash", "no_root_squash", "all_squash")
`),
      good('etc/exports', `
/srv/media 192.0.2.0/28(ro,all_squash,insecure)
`),
      good('setup.sh', `
vserver export-policy rule create -vserver vs1 -policyname default -clientmatch 0.0.0.0/0 -rorule sys -rwrule never -superuser none
`),
      good('etc/exports', `
/srv/nfs4  *(rw,sec=krb5p,no_subtree_check)
`),
      good('docker/share.yml', `
services:
  nfs:
    image: registry.example.com/nfs-server:12
    environment:
      - SHARED_DIRECTORY=/data
      - PERMITTED=192.0.2.10
      - READ_ONLY=true
`),
      good('roles/storage/tasks/main.yml', `
- name: shared folder
  community.general.zfs:
    name: tank/team
    state: present
    extra_zfs_properties:
      compression: lz4
      sharenfs: "off"
`),
      good('infra/efs.tf', `
resource "aws_security_group_rule" "folder" {
  type        = "ingress"
  from_port   = 2049
  to_port     = 2049
  protocol    = "tcp"
  cidr_blocks = ["10.20.0.0/16"]
}
`),
      good('scripts/firewall.sh', `
#!/bin/sh
ufw allow ssh
ufw allow from 192.0.2.0/24 to any port 2049
ufw enable
`),
      good('scripts/storage.sh', `
#!/bin/sh
zfs create tank/data
zfs set sharenfs="rw=@192.0.2.0/24,sec=krb5p" tank/data
`),
      good('etc/exports', `
/srv/shop web1.example.com(rw,sync,root_squash,sec=krb5p)
/srv/docs *(ro,all_squash)
/srv/media 192.0.2.10(rw,sync) 192.0.2.11(rw,sync)
`),
      good('scripts/setup-nfs.sh', `
#!/bin/bash
echo "/srv/media 192.0.2.10(rw,sync,root_squash)" | sudo tee -a /etc/exports
mount -t nfs4 -o sec=krb5p files.example.com:/srv/media /mnt
`),
      good('infra/filestore.tf', `
resource "google_filestore_instance" "shop" {
  file_shares {
    name = "shop"
    nfs_export_options {
      ip_ranges   = ["10.20.0.0/28"]
      squash_mode = "ROOT_SQUASH"
    }
  }
}
`),
    ],
  },
};

#!/usr/bin/env bash
# Wakes gateway-worker once a minute so it can scale to zero in between.
#
# The worker runs no loop of its own (deploy-cloud-run.yml sets GATEWAY_WORKER_TICK). Each call
# to POST /internal/worker/tick expires due approvals, settles stuck tool calls, delivers due
# webhooks and takes the status sample, then returns. This script sets up who makes that call:
#   - a service account for the job, holding roles/run.invoker on gateway-worker only
#   - a Cloud Scheduler job that POSTs the tick each minute with that account's OIDC token
#
# Run it once, right after the first deploy that turns the worker's loop off, as someone who can grant IAM
# and create Scheduler jobs (a project owner). The GitHub deployer cannot. Safe to re-run.
# See infra/gcp/README.md, "Worker schedule".
set -euo pipefail

: "${GCP_PROJECT_ID:?GCP_PROJECT_ID is required}"
GCP_REGION="${GCP_REGION:-asia-east1}"
WORKER_SERVICE="${WORKER_SERVICE:-gateway-worker}"
SCHEDULER_SA_NAME="${SCHEDULER_SA_NAME:-gateway-scheduler}"
SCHEDULER_SA="${SCHEDULER_SA_NAME}@${GCP_PROJECT_ID}.iam.gserviceaccount.com"
JOB_NAME="${JOB_NAME:-gateway-worker-tick}"
# Cloud Scheduler's shortest interval. Approvals expire and webhooks go out up to this late.
SCHEDULE="${SCHEDULE:-* * * * *}"
TICK_PATH="/internal/worker/tick"

gcloud config set project "${GCP_PROJECT_ID}" >/dev/null
gcloud services enable cloudscheduler.googleapis.com

worker_url="$(gcloud run services describe "${WORKER_SERVICE}" \
  --region "${GCP_REGION}" --format='value(status.url)')"
if [[ -z "${worker_url}" ]]; then
  echo "Cloud Run service ${WORKER_SERVICE} not found in ${GCP_REGION}" >&2
  exit 1
fi

echo "Ensuring service account ${SCHEDULER_SA}"
gcloud iam service-accounts describe "${SCHEDULER_SA}" >/dev/null 2>&1 || \
gcloud iam service-accounts create "${SCHEDULER_SA_NAME}" \
  --display-name "Wakes ${WORKER_SERVICE} each minute"

echo "Letting it invoke ${WORKER_SERVICE} (and nothing else)"
gcloud run services add-iam-policy-binding "${WORKER_SERVICE}" \
  --region "${GCP_REGION}" \
  --member "serviceAccount:${SCHEDULER_SA}" \
  --role roles/run.invoker >/dev/null

# The run.app URL, not a custom domain: internal ingress lets Cloud Scheduler in only there.
job_flags=(
  --location "${GCP_REGION}"
  --schedule "${SCHEDULE}"
  --time-zone "Etc/UTC"
  --uri "${worker_url}${TICK_PATH}"
  --http-method POST
  --oidc-service-account-email "${SCHEDULER_SA}"
  --oidc-token-audience "${worker_url}"
  --attempt-deadline 180s
  --max-retry-attempts 0
)
if gcloud scheduler jobs describe "${JOB_NAME}" --location "${GCP_REGION}" >/dev/null 2>&1; then
  echo "Updating Scheduler job ${JOB_NAME}"
  gcloud scheduler jobs update http "${JOB_NAME}" "${job_flags[@]}"
else
  echo "Creating Scheduler job ${JOB_NAME}"
  gcloud scheduler jobs create http "${JOB_NAME}" "${job_flags[@]}"
fi

echo "Calling the tick once now"
gcloud scheduler jobs run "${JOB_NAME}" --location "${GCP_REGION}"
echo "Done. Check: gcloud scheduler jobs describe ${JOB_NAME} --location ${GCP_REGION} --format='value(status,lastAttemptTime)'"

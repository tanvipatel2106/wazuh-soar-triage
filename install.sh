#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/wazuh-soar-triage"
WAZUH_INTEGRATIONS_DIR="/var/ossec/integrations"
NGINX_BLOCKLIST="/etc/nginx/conf.d/soar_blocklist.conf"
SUDOERS_FILE="/etc/sudoers.d/wazuh-soar"

if [[ $EUID -ne 0 ]]; then
  echo "[!] Please run install.sh with sudo: sudo ./install.sh"
  exit 1
fi

echo "[*] Installing wazuh-soar-triage to ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"/{integrator,engine,tests,data}
cp -r ./engine/* "${INSTALL_DIR}/engine/"
cp -r ./integrator/* "${INSTALL_DIR}/integrator/"
cp -r ./tests/* "${INSTALL_DIR}/tests/"
cp ./config.example.yaml "${INSTALL_DIR}/config.example.yaml"
touch "${INSTALL_DIR}/engine/__init__.py"

if [[ ! -f "${INSTALL_DIR}/config.yaml" ]]; then
  cp "${INSTALL_DIR}/config.example.yaml" "${INSTALL_DIR}/config.yaml"
  sed -i "s|/home/tanvi/wazuh-soar-triage|${INSTALL_DIR}\vert{}g" "${INSTALL_DIR}/config.yaml"
  echo "[*] Created default ${INSTALL_DIR}/config.yaml (mode: dry-run)."
fi

sed -i "s|/home/tanvi/wazuh-soar-triage|${INSTALL_DIR}\vert{}g" "${INSTALL_DIR}/integrator/custom-soar-triage"

echo "[*] Setting ownership and permissions..."
chown -R root:wazuh "${INSTALL_DIR}"
chmod -R 755 "${INSTALL_DIR}"
chmod -R 775 "${INSTALL_DIR}/data"
chmod +x "${INSTALL_DIR}/engine/analyst_review.py"

if [[ -d "${WAZUH_INTEGRATIONS_DIR}" ]]; then
  cp "${INSTALL_DIR}/integrator/custom-soar-triage" "${WAZUH_INTEGRATIONS_DIR}/custom-soar-triage"
  chown root:wazuh "${WAZUH_INTEGRATIONS_DIR}/custom-soar-triage"
  chmod 750 "${WAZUH_INTEGRATIONS_DIR}/custom-soar-triage"
  echo "[*] Installed integration wrapper to ${WAZUH_INTEGRATIONS_DIR}/custom-soar-triage."
else
  echo "[!] ${WAZUH_INTEGRATIONS_DIR} not found. Install Wazuh Manager before enabling integration."
fi

if [[ -d "/etc/nginx/conf.d" ]]; then
  touch "${NGINX_BLOCKLIST}"
  chown root:wazuh "${NGINX_BLOCKLIST}"
  chmod 664 "${NGINX_BLOCKLIST}"
  echo "[*] Prepared Nginx dynamic blocklist at ${NGINX_BLOCKLIST}."
fi

NGINX_BIN=$(command -v nginx || echo "/usr/sbin/nginx")
SYSTEMCTL_BIN=$(command -v systemctl || echo "/bin/systemctl")
echo "wazuh ALL=(root) NOPASSWD: ${NGINX_BIN} -t,${SYSTEMCTL_BIN} reload nginx" > "${SUDOERS_FILE}"
chmod 440 "${SUDOERS_FILE}"

echo ""
echo "[+] Installation complete!"
echo "    1. Edit ${INSTALL_DIR}/config.yaml to add your AbuseIPDB key and set response.mode ('dry-run' or 'nginx')."
echo "    2. Ensure 'include ${NGINX_BLOCKLIST};' is inside your Nginx server/http block."
echo "    3. Add the <integration> block for 'custom-soar-triage' to /var/ossec/etc/ossec.conf and restart wazuh-manager."

source "$H/fwns.sh"
# The two commands of examples/README.md:
( cd "$PKG/examples"; sudo install -o root -g root -m 755 tum-block.sh /usr/local/sbin/tum-block
echo 'n8n ALL=(root) NOPASSWD: /usr/local/sbin/tum-block' | sudo tee /etc/sudoers.d/n8n )
sudo useradd -m -s /bin/bash n8n; ssh-keygen -q -t ed25519 -N '' -f id; sudo install -d -o n8n -m 700 /home/n8n/.ssh; sudo install -o n8n -m 600 id.pub /home/n8n/.ssh/authorized_keys
sudo mkdir -p /run/sshd; at fw /usr/sbin/sshd -o PidFile=/run/sshd-fw.pid -o ListenAddress=192.168.1.1
jq -n --rawfile k id '[{type:"sshPrivateKey",data:{host:"192.168.1.1",port:22,username:"n8n",privateKey:$k,passphrase:""}}]' >cred.json
VERSION="$(nft --version), Linux $(uname -r)"
for a in "add 1.2.3.4;id" "add 10.0.0.0/8" "add ::1" "drop 1.2.3.4" "add"; do if sudo -u n8n sudo ip netns exec fw true 2>/dev/null; then echo "the n8n account can do more than tum-block"; exit 1; fi; if at fw /usr/local/sbin/tum-block $a; then echo "tum-block took: $a"; exit 1; fi; done

# Runs inside the virtual machine: what a person does on an ordinary day.
as_tester() { sudo -u tester "$@"; }
setup() {
    as_tester mkdir -p -m 700 /home/tester/.ssh
    as_tester ssh-keygen -q -t ed25519 -N '' -f /home/tester/.ssh/id_ed25519
    as_tester cp /home/tester/.ssh/id_ed25519.pub /home/tester/.ssh/authorized_keys
    echo 'StrictHostKeyChecking no' | as_tester tee /home/tester/.ssh/config > /dev/null
}
visits() {      # logins over the network, a command as administrator, a changed file
    local i
    for i in $(seq "$1"); do
        as_tester ssh localhost "sudo -n id > /dev/null; echo visit $i >> notes; ls -l > list.txt"
        sleep 5
    done
}

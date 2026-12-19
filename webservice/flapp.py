import os
import sys
import signal
import atexit
import configparser
import subprocess
import csv
import string
import random
import psutil
import json
import traceback
import requests
import time
import tempfile
import shutil
import threading
from werkzeug.utils import secure_filename
from distutils.version import LooseVersion
from flask import Flask
from flask import request, redirect, render_template, url_for

from . import config_utils
from . import __version__

app = Flask(__name__)
authenticators = []
repo_scan_lock = threading.Lock()
repo_scan_proc = None

def handle_exit(*args):
    config_utils.unload_cron()

@app.route('/')
def index_page():
    config = config_utils.get_config()
    data = {s:dict(config.items(s)) for s in config.sections()}
    del data['threatworx']['token']
    config.remove_option('discovery_app','error_msg')
    config.remove_option('discovery_app','success_msg')
    config_utils.write_config(config)
    if config['discovery_app']['auth'] == 'no':
        return redirect("/authenticate")
    return render_template("login.html", data=data)

@app.route("/authenticate", methods=['POST','GET'])
def authenticate():
    global authenticators
    config = config_utils.get_config()
    if config['discovery_app']['auth'] == 'yes' and not config_utils.validate_password(request.form['password']):
        config.set('discovery_app','error_msg', "Authentication failed")
        config_utils.write_config(config)
        return redirect("/")
    letters = string.printable[:62]
    authenticator = ''.join(random.choice(letters) for i in range(32))
    authenticators.append(authenticator)
    return redirect(url_for('app_page',auth=authenticator))

def check_upgrade():
    out = ''
    url = 'https://hub.docker.com/v2/repositories/threatworx/discovery_app/tags/?page_size=2'
    try:
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            oj = json.loads(response.text)
            lver = oj['results'][1]['name']
            if LooseVersion(__version__) < LooseVersion(lver): 
                out = "(upgrade available)"
    except:
        pass
    return out

@app.route('/app')
def app_page():
    config = config_utils.get_config()
    auth = request.args.get('auth') 
    if not auth or auth not in authenticators:
        config.set('discovery_app','error_msg', "Not authenticated")
        config_utils.write_config(config)
        return redirect("/")
    data = {s:dict(config.items(s)) for s in config.sections()}
    data['authenticator'] = auth
    escaped_data = {s:json.dumps(dict(config.items(s))) for s in config.sections()}
    vstr = 'v'+__version__
    upgradestr = check_upgrade()
    data['discovery_app']['version'] = 'v'+__version__+' '+check_upgrade()
    passive_procs = config_utils.find_passive_procs()
    try:
        interfaces = sorted(i for i in psutil.net_if_stats().keys() if i != 'lo')
    except Exception:
        interfaces = []
    data['passive'] = {
        'running': len(passive_procs) > 0,
        'interface': config['discovery_app'].get('passive_interface', ''),
        'run_id': config_utils.PASSIVE_RUN_ID,
        'report_interval': config_utils.PASSIVE_REPORT_INTERVAL,
        'interfaces': interfaces,
        'log_exists': os.path.isfile('/tmp/'+config_utils.PASSIVE_RUN_ID),
    }
    data['repo'] = {
        'running': repo_scan_running(),
        'max_bytes': config_utils.REPO_MAX_BYTES,
        'max_files': config_utils.REPO_MAX_FILES,
    }
    #del data['threatworx']['token']
    config.remove_option('discovery_app','error_msg')
    config.remove_option('discovery_app','success_msg')
    config_utils.write_config(config)
    return render_template("config.html", data=data, escaped_data=escaped_data)

@app.route("/save_creds", methods=['POST'])
def handle_save_creds():
    config = config_utils.get_config()
    authenticator = request.args.get('auth') 

    config_utils.save_creds(config, request)
    config = config_utils.get_config()
    config_utils.refresh_tw_creds(config)
    config.set('discovery_app','success_msg', "Saved ThreatWorx credentials")
    config_utils.write_config(config)
    return redirect(url_for('app_page',auth=authenticator))

@app.route("/save_scan", methods=['POST'])
def handle_save_config():
    config = config_utils.get_config()
    authenticator = request.args.get('auth') 

    # Make sure threatworx credentials are already set
    if config['threatworx']['token'] == None or config['threatworx']['token'] == '':
        config.set('discovery_app','error_msg', "Error: Please save Threatworx credentials before configuring a discovery scan")
        config_utils.write_config(config)
        return redirect(url_for('app_page',auth=authenticator))

    scan_name = request.form['scan_name']

    config_utils.add_scan(config, request)
    config = config_utils.get_config()
    config_utils.refresh_tw_creds(config)
    twigs_cmd = config_utils.create_twigs_cmd(config, scan_name, request.form['scan_type'])
    config_utils.create_cron_entry(config, scan_name, twigs_cmd)
    if 'run_now' in request.form and request.form['run_now'] == 'on':
        proc = subprocess.Popen([twigs_cmd], shell=True, stdin=None, stdout=None, stderr=None, close_fds=True)
    config.set('discovery_app','success_msg', "Saved schedule for '"+scan_name+"'")
    config_utils.write_config(config)
    return redirect(url_for('app_page',auth=authenticator))

@app.route("/upload_sbom", methods=['POST'])
def upload_sbom():
    config = config_utils.get_config()
    authenticator = request.args.get('auth')
    if not authenticator or authenticator not in authenticators:
        config.set('discovery_app','error_msg', "Not authenticated")
        config_utils.write_config(config)
        return redirect("/")

    def fail(msg):
        config.set('discovery_app','error_msg', "Error: "+msg)
        config_utils.write_config(config)
        return redirect(url_for('app_page',auth=authenticator,tab='sbom'))

    if config['threatworx']['token'] == None or config['threatworx']['token'] == '':
        return fail("Please save Threatworx credentials before uploading an SBOM")

    sbom_file = request.files.get('sbom_file')
    standard = request.form.get('sbom_standard', '')
    sbom_format = request.form.get('sbom_format', '')
    asset_name = request.form.get('sbom_asset_name', '').strip()
    if not sbom_file or sbom_file.filename == '':
        return fail("Please select an SBOM file to upload")
    if standard not in config_utils.SBOM_STANDARDS:
        return fail("Invalid SBOM standard '"+standard+"'")
    if sbom_format not in config_utils.SBOM_FORMATS:
        return fail("Invalid SBOM format '"+sbom_format+"'")
    if asset_name == '':
        return fail("Please specify an asset name")

    run_id = 'sbom' + time.strftime('%Y%m%d%H%M%S')
    upload_dir = os.path.join(tempfile.gettempdir(), 'tw_sbom_uploads')
    os.makedirs(upload_dir, mode=0o700, exist_ok=True)
    input_file = os.path.join(upload_dir, run_id + '_' + (secure_filename(sbom_file.filename) or 'sbom'))
    sbom_file.save(input_file)

    config_utils.refresh_tw_creds(config)
    twigs_cmd = config_utils.create_sbom_cmd(config, run_id, input_file, standard, sbom_format, asset_name)
    subprocess.Popen([twigs_cmd], shell=True, stdin=None, stdout=None, stderr=None, close_fds=True)

    config.set('discovery_app','last_sbom_run', run_id)
    config.set('discovery_app','last_sbom_asset', asset_name)
    config.set('discovery_app','success_msg', "Started SBOM upload for asset '"+asset_name+"'")
    config_utils.write_config(config)
    return redirect(url_for('app_page',auth=authenticator,tab='sbom'))

def repo_scan_running():
    return repo_scan_proc is not None and repo_scan_proc.poll() is None

# Called from the page using XMLHttpRequest, hence responds with JSON
@app.route("/upload_repo", methods=['POST'])
def upload_repo():
    global repo_scan_proc
    authenticator = request.args.get('auth')
    if not authenticator or authenticator not in authenticators:
        return {'error': "Not authenticated"}, 401

    # Check everything possible before the request body is read
    if not request.content_length:
        return {'error': "Please select a folder to scan"}, 400
    if request.content_length > config_utils.REPO_MAX_REQUEST_BYTES:
        return {'error': "The selected folder is too large"}, 413
    if not config_utils.get_config()['threatworx'].get('token'):
        return {'error': "Please save Threatworx credentials before scanning a folder"}, 400
    if not repo_scan_lock.acquire(blocking=False):
        return {'error': "Another folder is being uploaded"}, 409
    upload_dir = None
    try:
        if repo_scan_running():
            return {'error': "Another folder scan is already in progress"}, 409

        repo_zip = request.files.get('repo_zip')
        asset_name = request.form.get('repo_asset_name', '').strip()
        if not repo_zip:
            return {'error': "Please select a folder to scan"}, 400
        if asset_name == '' or not asset_name.isprintable():
            return {'error': "Please specify a valid asset name"}, 400
        options = [switch for field, switch in (('repo_sast', '--sast'), ('repo_secrets', '--secrets_scan'),
                   ('repo_iac', '--iac_checks'), ('repo_nocode', '--no_code')) if request.form.get(field) == 'on']

        # twigs reports paths relative to the repo only if it is under /tmp/
        upload_dir = tempfile.mkdtemp(prefix=os.path.basename(config_utils.REPO_UPLOAD_PREFIX), dir='/tmp')
        repo_dir = os.path.join(upload_dir, 'src')
        os.mkdir(repo_dir)
        zip_file = os.path.join(upload_dir, 'repo.zip')
        repo_zip.save(zip_file)
        try:
            config_utils.extract_repo_zip(zip_file, repo_dir)
        except ValueError as e:
            return {'error': str(e)}, 400
        os.remove(zip_file)

        # The upload can take a while, so use the config as it is now
        config = config_utils.get_config()
        run_id = 'repo' + time.strftime('%Y%m%d%H%M%S')
        config_utils.refresh_tw_creds(config)
        twigs_cmd = config_utils.create_repo_upload_cmd(config, run_id, upload_dir, repo_dir, asset_name, options)
        repo_scan_proc = subprocess.Popen([twigs_cmd], shell=True, stdin=None, stdout=None, stderr=None, close_fds=True)
        upload_dir = None # now deleted by the command

        config.set('discovery_app','last_repo_run', run_id)
        config.set('discovery_app','last_repo_asset', asset_name)
        config.set('discovery_app','success_msg', "Started code scan for asset '"+asset_name+"'")
        config_utils.write_config(config)
        return {'redirect': url_for('app_page',auth=authenticator,tab='repo')}
    finally:
        if upload_dir is not None:
            shutil.rmtree(upload_dir, ignore_errors=True)
        repo_scan_lock.release()

def _passive_redirect(config, authenticator, error=None, success=None):
    if error:
        config.set('discovery_app','error_msg', "Error: "+error)
    if success:
        config.set('discovery_app','success_msg', success)
    config_utils.write_config(config)
    return redirect(url_for('app_page',auth=authenticator,tab='passive'))

@app.route("/start_passive", methods=['POST'])
def start_passive():
    config = config_utils.get_config()
    authenticator = request.args.get('auth')
    if not authenticator or authenticator not in authenticators:
        config.set('discovery_app','error_msg', "Not authenticated")
        config_utils.write_config(config)
        return redirect("/")

    if config['threatworx']['token'] == None or config['threatworx']['token'] == '':
        return _passive_redirect(config, authenticator, error="Please save Threatworx credentials before starting passive discovery")

    interface = request.form.get('passive_interface', '').strip()
    if not config_utils.valid_interface(interface):
        return _passive_redirect(config, authenticator, error="Invalid network interface '"+interface+"'")

    if config_utils.find_passive_procs():
        return _passive_redirect(config, authenticator, error="Passive discovery is already running")

    config.set('discovery_app','passive_interface', interface)
    config_utils.refresh_tw_creds(config)
    twigs_cmd = config_utils.create_passive_cmd(config, interface)
    with open('/tmp/'+config_utils.PASSIVE_RUN_ID, 'w') as log_fd:
        subprocess.Popen(twigs_cmd, stdin=subprocess.DEVNULL, stdout=log_fd, stderr=subprocess.STDOUT,
                         close_fds=True, start_new_session=True)
    return _passive_redirect(config, authenticator, success="Started passive discovery on interface '"+interface+"'")

@app.route("/stop_passive", methods=['POST'])
def stop_passive():
    config = config_utils.get_config()
    authenticator = request.args.get('auth')
    if not authenticator or authenticator not in authenticators:
        config.set('discovery_app','error_msg', "Not authenticated")
        config_utils.write_config(config)
        return redirect("/")

    procs = config_utils.find_passive_procs()
    if not procs:
        return _passive_redirect(config, authenticator, error="Passive discovery is not running")

    # SIGTERM lets twigs stop its capture and clean up; force kill whatever
    # (including child processes) is still around after a grace period.
    children = []
    for p in procs:
        try:
            children.extend(p.children(recursive=True))
            p.terminate()
        except psutil.Error:
            pass
    gone, alive = psutil.wait_procs(procs, timeout=10)
    for p in alive + [c for c in children if c.is_running()]:
        try:
            p.kill()
        except psutil.Error:
            pass
    return _passive_redirect(config, authenticator, success="Stopped passive discovery")

@app.route("/delete_scan", methods=['GET'])
def delete_config():
    authenticator = request.args.get('auth') 
    scan_name = request.args.get('scan_name')
    config = config_utils.get_config()
    if not config.has_section(scan_name):
        config.set('discovery_app','error_msg', "Error: Invalid discovery name '"+scan_name+"'")
        config_utils.write_config(config)
        return redirect("/app")
    config_utils.remove_cron_entry(config,scan_name)
    config.remove_section(scan_name)
    config_utils.remove_scan_files(scan_name)
    config.set('discovery_app','success_msg', "Deleted discovery configuration '"+scan_name+"'")
    config_utils.write_config(config)
    return redirect(url_for('app_page',auth=authenticator))

@app.route("/run_scan", methods=['GET'])
def run_config():
    authenticator = request.args.get('auth') 
    scan_name = request.args.get('scan_name')
    scan_type = request.args.get('scan_type')
    config = config_utils.get_config()

    # check if discovery is already in progress
    plist = psutil.process_iter()
    running = False
    for p in plist:
        try:
            if scan_name in p.cmdline() and '--run_id' in p.cmdline():
                running = True
        except:
            # exception in psutil ignore
            #traceback.print_exc()
            pass

    if running:
        config.set('discovery_app','error_msg', "Discovery is already in progress for '"+scan_name+"'")
        config_utils.write_config(config)
        return redirect(url_for('app_page',auth=authenticator))

    twigs_cmd = config_utils.create_twigs_cmd(config, scan_name, scan_type)
    proc = subprocess.Popen([twigs_cmd], shell=True, stdin=None, stdout=None, stderr=None, close_fds=True)
    config.set('discovery_app','success_msg', "Started new discovery run for '"+scan_name+"'")
    config_utils.write_config(config)
    return redirect(url_for('app_page',auth=authenticator))

@app.route("/view_log", methods=['GET'])
def view_log():
    auth = request.args.get('auth')
    if not auth or auth not in authenticators:
        return 'Not authenticated', 401, {'Content-Type': 'text/plain'}
    scan_name = request.args.get('scan_name') or ''
    # Only plain log names under /tmp, no path components
    if scan_name == '' or os.path.basename(scan_name) != scan_name or scan_name.startswith('.'):
        return 'Invalid log name', 400, {'Content-Type': 'text/plain'}
    log_file = "/tmp/"+scan_name
    
    if os.path.isfile(log_file):
        f = open(log_file, 'r', encoding='latin-1')
        contents = f.read()
        f.close()

        return contents, 200, {'Content-Type': 'text/plain'}
    return 'Log for '+scan_name+' not available', 404, {'Content-Type': 'text/plain'}

@app.route("/logout")
def logout():
    global authenticators
    authenticator = request.args.get('auth')
    if authenticator in authenticators:
        authenticators.remove(authenticator)
    return redirect("/")

@app.route("/run_status")
def run_status():
    global authenticators
    auth = request.args.get('auth') 
    if not auth or auth not in authenticators:
        return '[]', 200, {'Content-Type': 'application/json'}
    plist = psutil.process_iter()
    config = config_utils.get_config()
    running_scans = []
    for p in plist:
        try:
            if '--run_id' not in p.cmdline():
                continue
            for s in config.sections():
                if s not in p.cmdline():
                    continue
                running_scans.append(s)
        except:
            # exception in psutil ignore
            pass

    if repo_scan_running():
        running_scans.append(config['discovery_app'].get('last_repo_run', ''))

    return json.dumps(running_scans), 200, {'Content-Type': 'application/json'}

@app.route("/stop_scan", methods=['GET'])
def stop_scan():
    global authenticators
    config = config_utils.get_config()
    auth = request.args.get('auth') 
    if not auth or auth not in authenticators:
        return '[]', 200, {'Content-Type': 'application/json'}
    runid = request.args.get('run_id')
    if not runid or runid == '':
        config.set('discovery_app','error_msg', "Invalid discovery run Id") 
        config_utils.write_config(config)
        return redirect("/app")
    plist = psutil.process_iter()
    killed = False
    for p in plist:
        try:
            if runid in p.cmdline() and '--run_id' in p.cmdline():
                killed = True
                p.kill()
        except:
            # exception in psutil ignore
            #traceback.print_exc()
            pass

    if killed:
        config.set('discovery_app','success_msg', "Stopped discovery run for '"+runid+"'")
    else:
        config.set('discovery_app','error_msg', "No running discovery for '"+runid+"'")
    config_utils.write_config(config)
    return redirect(url_for('app_page',auth=auth))

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=int("80"))
atexit.register(handle_exit)
signal.signal(signal.SIGTERM, handle_exit)
signal.signal(signal.SIGINT, handle_exit)
config_utils.reload_config()
config_utils.remove_stale_repo_uploads()

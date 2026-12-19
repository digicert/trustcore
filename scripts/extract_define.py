import json
import re
import sys
from pathlib import Path

def get_most_child_dir(path):
    return Path(path).name

def write_header(path, guard, macros, excluded):
    with open(path, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write(f"#ifndef {guard}\n")
        f.write(f"#define {guard}\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")
        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(macros):
            if macro not in excluded:
                f.write(f"#ifndef {macro}\n")
                f.write(f"#define {macro}\n")
                f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write(f"#endif /* {guard} */\n")
        f.write("\n")

    print(f"✅ {path} generated successfully.")


def extract_macros(json_path, all_header_file, ci_example_file, ssh_server_file, ssh_client_file, mqtt_client_file, ssl_server_file, ssl_client_file, dtls_server_file, dtls_client_file):
    with open(json_path, 'r') as f:
        compile_commands = json.load(f)

    # Macros to filter out from generated header files
    exclude_macros = {
        '__ENABLE_DIGICERT_ESTC__',
        '__ENABLE_DIGICERT_SCEPC__'
    }

    ci_example_macros = set()
    ssh_client_macros = set()
    ssh_server_macros = set()
    mqtt_client_macros = set()
    ssl_macros = set()
    dtls_server_macros = set()
    dtls_client_macros = set()
    nanosec_macros = set()
    for entry in compile_commands:
        command = entry.get('command', '')
        arguments = entry.get('arguments', [])
        directory = entry.get('directory', '')

        dir_name = get_most_child_dir(directory)

        # Extract macros from 'command' string
        if dir_name == 'crypto_interface_example':
            ci_example_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    ci_example_macros.add(arg[2:])
        elif dir_name == 'ssh_client':
            ssh_client_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    ssh_client_macros.add(arg[2:])
        elif dir_name == 'ssh_server':
            ssh_server_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    ssh_server_macros.add(arg[2:])
        elif dir_name == 'mqtt_client':
            mqtt_client_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    mqtt_client_macros.add(arg[2:])
        elif dir_name == 'nanossl' or dir_name == 'ssl_client' or dir_name == 'ssl_server':
            ssl_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    ssl_macros.add(arg[2:])
            if dir_name == 'nanossl':
                dtls_server_macros.update(re.findall(r'-D(\w+)', command))
                dtls_client_macros.update(re.findall(r'-D(\w+)', command))
                for arg in arguments:
                    if arg.startswith('-D'):
                        dtls_server_macros.add(arg[2:])
                        dtls_client_macros.add(arg[2:])
        elif dir_name == 'dtls_server':
            dtls_server_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    dtls_server_macros.add(arg[2:])
        elif dir_name == 'dtls_client':
            dtls_client_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    dtls_client_macros.add(arg[2:])
        elif dir_name == 'nanosec':
            nanosec_macros.update(re.findall(r'-D(\w+)', command))
            for arg in arguments:
                if arg.startswith('-D'):
                    nanosec_macros.add(arg[2:])
        else:
            ci_example_macros.update(re.findall(r'-D(\w+)', command))
            ssh_client_macros.update(re.findall(r'-D(\w+)', command))
            ssh_server_macros.update(re.findall(r'-D(\w+)', command))
            mqtt_client_macros.update(re.findall(r'-D(\w+)', command))
            ssl_macros.update(re.findall(r'-D(\w+)', command))
            dtls_server_macros.update(re.findall(r'-D(\w+)', command))
            dtls_client_macros.update(re.findall(r'-D(\w+)', command))

            # Extract macros from 'arguments' list
            for arg in arguments:
                if arg.startswith('-D'):
                    ci_example_macros.add(arg[2:])
                    ssh_client_macros.add(arg[2:])
                    ssh_server_macros.add(arg[2:])
                    mqtt_client_macros.add(arg[2:])
                    ssl_macros.add(arg[2:])
                    dtls_server_macros.add(arg[2:])
                    dtls_client_macros.add(arg[2:])

    # DTLS macros come from the shared nanossl library; keep them out of the TLS-only headers
    ssl_macros = {m for m in ssl_macros if 'DTLS' not in m}

    with open(all_header_file, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write("#ifndef __MOPTIONS_CUSTOM_ALL_HEADER__\n")
        f.write("#define __MOPTIONS_CUSTOM_ALL_HEADER__\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")

        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(ci_example_macros | ssh_server_macros | ssh_client_macros | mqtt_client_macros | ssl_macros):
            f.write(f"#ifndef {macro}\n")
            f.write(f"#define {macro}\n")
            f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write("#endif /* __MOPTIONS_CUSTOM_ALL_HEADER__ */\n")
        f.write("\n")

    print(f"✅ {all_header_file} generated successfully.")

    with open(ci_example_file, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write("#ifndef __MOPTIONS_CUSTOM_CI_EXAMPLE_HEADER__\n")
        f.write("#define __MOPTIONS_CUSTOM_CI_EXAMPLE_HEADER__\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")

        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(ci_example_macros):
            f.write(f"#ifndef {macro}\n")
            f.write(f"#define {macro}\n")
            f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write("#endif /* __MOPTIONS_CUSTOM_CI_EXAMPLE_HEADER__ */\n")
        f.write("\n")

    print(f"✅ {ci_example_file} generated successfully.")

    with open(ssh_server_file, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write("#ifndef __MOPTIONS_CUSTOM_SSH_SERVER_HEADER__\n")
        f.write("#define __MOPTIONS_CUSTOM_SSH_SERVER_HEADER__\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")

        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(ssh_server_macros):
            if macro not in exclude_macros and macro != "__ENABLE_DIGICERT_SSH_CLIENT__":
                f.write(f"#ifndef {macro}\n")
                f.write(f"#define {macro}\n")
                f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write("#endif /* __MOPTIONS_CUSTOM_SSH_SERVER_HEADER__ */\n")
        f.write("\n")

    print(f"✅ {ssh_server_file} generated successfully.")

    with open(ssh_client_file, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write("#ifndef __MOPTIONS_CUSTOM_SSH_CLIENT_HEADER__\n")
        f.write("#define __MOPTIONS_CUSTOM_SSH_CLIENT_HEADER__\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")

        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(ssh_client_macros):
            if macro not in exclude_macros and macro != "__ENABLE_DIGICERT_SSH_SERVER__":
                f.write(f"#ifndef {macro}\n")
                f.write(f"#define {macro}\n")
                f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write("#endif /* __MOPTIONS_CUSTOM_SSH_CLIENT_HEADER__ */\n")
        f.write("\n")

    print(f"✅ {ssh_client_file} generated successfully.")

    with open(mqtt_client_file, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write("#ifndef __MOPTIONS_CUSTOM_MQTT_CLIENT_HEADER__\n")
        f.write("#define __MOPTIONS_CUSTOM_MQTT_CLIENT_HEADER__\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")

        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(mqtt_client_macros):
            f.write(f"#ifndef {macro}\n")
            f.write(f"#define {macro}\n")
            f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write("#endif /* __MOPTIONS_CUSTOM_MQTT_CLIENT_HEADER__ */\n")
        f.write("\n")

    print(f"✅ {mqtt_client_file} generated successfully.")

    with open(ssl_server_file, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write("#ifndef __MOPTIONS_CUSTOM_SSL_SERVER_HEADER__\n")
        f.write("#define __MOPTIONS_CUSTOM_SSL_SERVER_HEADER__\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")

        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(ssl_macros):
            if macro not in exclude_macros and "__ENABLE_DIGICERT_SSL_CLIENT__" != macro and "__ENABLE_DIGICERT_SSL_CLIENT_EXAMPLE__" != macro:
                f.write(f"#ifndef {macro}\n")
                f.write(f"#define {macro}\n")
                f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write("#endif /* __MOPTIONS_CUSTOM_SSL_SERVER_HEADER__ */\n")
        f.write("\n")

    print(f"✅ {ssl_server_file} generated successfully.")

    with open(ssl_client_file, 'w') as f:
        f.write("/* Auto-generated header file with build macros */\n")
        f.write("#ifndef __MOPTIONS_CUSTOM_SSL_CLIENT_HEADER__\n")
        f.write("#define __MOPTIONS_CUSTOM_SSL_CLIENT_HEADER__\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("extern \"C\" {\n")
        f.write("#endif\n")

        f.write("\n")
        f.write("/*------------------------------------------------------------------*/\n")
        f.write("\n")

        for macro in sorted(ssl_macros):
            if macro not in exclude_macros and "__ENABLE_DIGICERT_SSL_SERVER__" != macro and "__ENABLE_DIGICERT_SSL_SERVER_EXAMPLE__" != macro:
                f.write(f"#ifndef {macro}\n")
                f.write(f"#define {macro}\n")
                f.write("#endif\n")
        f.write("\n")
        f.write("#ifdef __cplusplus\n")
        f.write("}\n")
        f.write("#endif\n")
        f.write("#endif /* __MOPTIONS_CUSTOM_SSL_CLIENT_HEADER__ */\n")
        f.write("\n")

    print(f"✅ {ssl_client_file} generated successfully.")

    write_header(dtls_server_file, "__MOPTIONS_CUSTOM_DTLS_SERVER_HEADER__", dtls_server_macros,
                 exclude_macros | {"__ENABLE_DIGICERT_DTLS_CLIENT__",
                                   "__ENABLE_DIGICERT_SSL_CLIENT__",
                                   "__ENABLE_DIGICERT_SSL_CLIENT_EXAMPLE__"})

    write_header(dtls_client_file, "__MOPTIONS_CUSTOM_DTLS_CLIENT_HEADER__", dtls_client_macros,
                 exclude_macros | {"__ENABLE_DIGICERT_DTLS_SERVER__",
                                   "__ENABLE_DIGICERT_SSL_SERVER__",
                                   "__ENABLE_DIGICERT_SSL_SERVER_EXAMPLE__"})

if __name__ == "__main__":
    if len(sys.argv) != 11:
        print("Usage: python extract_define.py <path_to_compile_commands.json> <all_header_file> <ci_example_file> <ssh_server_file> <ssh_client_file> <mqtt_client_file> <ssl_server_file> <ssl_client_file> <dtls_server_file> <dtls_client_file>")
        sys.exit(1)

    extract_macros(*sys.argv[1:])

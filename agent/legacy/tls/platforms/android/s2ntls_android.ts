import { socket_library } from "../../../../platforms/android.js";
import { S2nTLS } from "../../../tls/libs/s2ntls.js";
import { devlog } from "../../../../util/log.js";
import { executeSSLLibrary } from "../../../shared/shared_functions_legacy.js";
import { sendKeylog } from "../../../../shared/shared_structures.js";
import { S2N_KEYLOG_API, keylogInjectorFor } from "../../../../shared/injected_keylog_callbacks.js";

export class S2nTLS_Android extends S2nTLS{

    constructor(public moduleName: string, public socket_library: String, is_base_hook: boolean){
        super(moduleName, socket_library);
    }

    execute_hooks(){
        this.install_plaintext_read_hook();
        this.install_plaintext_write_hook();
        this.install_tls_keys_callback_hook();
    }

    //if set_config is called, the keylog callback is set
    install_tls_keys_callback_hook(){
        const injector = keylogInjectorFor(S2N_KEYLOG_API, this.addresses[this.module_name]["s2n_config_set_key_log_cb"]);

        S2nTLS.s2n_set_key_log_cb = new NativeFunction(this.addresses[this.module_name]["s2n_config_set_key_log_cb"], "int", ["pointer", "pointer", "pointer"]);

        Interceptor.attach(this.addresses[this.module_name]["s2n_config_new"],
            {
            onLeave: function(retval: any){
                injector.inject(retval, S2nTLS.keylog_callback);
            }
        })

        // In case a callback is set by the appliction, we attach to this callback instead
        Interceptor.attach(this.addresses[this.module_name]["s2n_config_set_key_log_cb"],
            {
                onEnter: function(args: any) {
                    let user_callback = args[1];
                    injector.noteAppCallback(args[0], user_callback);
                    if (user_callback.isNull()) return;   // the app, or friTap's detach, removes the callback

                    Interceptor.attach(user_callback, {
                        onEnter: function(args: any) {
                            let logline = args[2];
                            let len = args[3];
                            sendKeylog(logline.readCString(len.toInt32()));
                        }
                    })
                }
            })

    }
}

export function s2ntls_execute(moduleName: string, is_base_hook: boolean){
    executeSSLLibrary(S2nTLS_Android, moduleName, socket_library, is_base_hook);
}

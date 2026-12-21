#include "bootstrap.h"

#include <CFNetwork/CFNetwork.h>
#include <dirent.h>
#include <errno.h>
#include <fnmatch.h>
#include <libgen.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "jailbreak.h"

#ifndef UNTETHER

static int mkdir_p(const char* path, mode_t mode) {
    char tmp[PATH_MAX];

    if (strlen(path) >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    strcpy(tmp, path);

    for (char* p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) && errno != EEXIST) return -1;
            *p = '/';
        }
    }

    if (mkdir(tmp, mode) && errno != EEXIST) return -1;

    return 0;
}

int download_file(const char* url, const char* path) {
    CFStringRef url_str = NULL;
    CFURLRef target_url = NULL;
    CFHTTPMessageRef request = NULL;
    CFReadStreamRef stream = NULL;
    CFMutableDictionaryRef properties = NULL;
    CFHTTPMessageRef response = NULL;
    uint8_t* temp_data = NULL;
    FILE* file = NULL;
    bool stream_open = false;
    int status = -1;
    char tmp_path[PATH_MAX];
    snprintf(tmp_path, sizeof(tmp_path), "%s.part", path);

    if ((url_str = CFStringCreateWithCString(NULL, url, kCFStringEncodingUTF8)) == NULL) goto done;
    if ((target_url = CFURLCreateWithString(NULL, url_str, NULL)) == NULL) goto done;
    if ((request = CFHTTPMessageCreateRequest(NULL, CFSTR("GET"), target_url, kCFHTTPVersion1_1)) == NULL) goto done;
    if ((stream = CFReadStreamCreateForHTTPRequest(NULL, request)) == NULL) goto done;
    if ((properties = CFDictionaryCreateMutable(NULL, 0, NULL, NULL)) == NULL) goto done;

    CFDictionarySetValue(properties, kCFStreamSSLLevel, kCFStreamSocketSecurityLevelNone);
    CFDictionarySetValue(properties, kCFStreamSSLValidatesCertificateChain, kCFBooleanFalse);
    CFDictionarySetValue(properties, kCFStreamSSLAllowsExpiredCertificates, kCFBooleanTrue);
    CFDictionarySetValue(properties, kCFStreamSSLAllowsAnyRoot, kCFBooleanTrue);
    CFDictionarySetValue(properties, kCFStreamSSLPeerName, kCFNull);
    CFDictionarySetValue(properties, kCFStreamSSLAllowsExpiredRoots, kCFBooleanTrue);

    CFReadStreamSetProperty(stream, kCFStreamPropertySSLSettings, properties);
    if (!CFReadStreamOpen(stream)) goto done;
    stream_open = true;

    if ((file = fopen(tmp_path, "wb")) == NULL) goto done;
    if ((temp_data = calloc(1, 0x1000)) == NULL) goto done;
    CFIndex read_count = 0;
    uint32_t total_size = 0;

    while ((read_count = CFReadStreamRead(stream, temp_data, 0x1000)) > 0) {
        fwrite((void*)temp_data, (size_t)read_count, 1, file);
        total_size += (uint32_t)read_count;
    }
    if (read_count < 0) goto done;

    response = (CFHTTPMessageRef)CFReadStreamCopyProperty(stream, kCFStreamPropertyHTTPResponseHeader);
    CFIndex http_status = CFHTTPMessageGetResponseStatusCode(response);
    if (http_status < 200 || http_status >= 300) goto done;

    CFStringRef content_length = CFHTTPMessageCopyHeaderFieldValue(response, CFSTR("Content-Length"));
    if (content_length != NULL) {
        SInt32 expected = CFStringGetIntValue(content_length);
        CFRelease(content_length);
        if ((uint32_t)expected != total_size) goto done;
    }

    fclose(file);
    file = NULL;
    if (rename(tmp_path, path)) goto done;
    sync();
    status = 0;

done:
    if (url_str != NULL) CFRelease(url_str);
    if (target_url != NULL) CFRelease(target_url);
    if (request != NULL) CFRelease(request);
    if (stream != NULL) {
        if (stream_open) {
            CFStreamStatus result = CFReadStreamGetStatus(stream);
            if (result != kCFStreamStatusNotOpen && result != kCFStreamStatusClosed && result != kCFStreamStatusError) {
                CFReadStreamClose(stream);
            }
        }
        CFRelease(stream);
    }

    if (properties != NULL) CFRelease(properties);
    if (response != NULL) CFRelease(response);
    if (temp_data != NULL) free(temp_data);
    if (file != NULL) fclose(file);
    if (status != 0) unlink(tmp_path);
    return status;
}

int copy_remote_file(const char* name, const char* path, mode_t mode, uid_t uid, gid_t gid) {
    char url[1024] = {0};
    snprintf(url, 1024 - 1, "http://192.168.1.227:8080/%s", name);  // TODO: real
    if (download_file(url, path) != 0) return -1;

    chmod(path, mode);
    chown(path, uid, gid);
    sync();
    return 0;
}

static int extract_tar(void) {
    FILE* f = fopen("/tmp/tar", "wb");
    if (!f) return -1;

    if (fwrite(tar, 1, tar_len, f) != tar_len) {
        fclose(f);
        return -1;
    }

    fclose(f);
    return 0;
}

static int extract_bootstrap(const char* path) {
    if (copy_remote_file("wtfis/bootstrap.tar", "/tmp/bootstrap.tar", 0644, 0, 0) != 0) {
        ERR("Failed to download bootstrap.tar");
        return -1;
    }
    LOG("Downloaded bootstrap.tar to /tmp/bootstrap.tar");

    if (extract_tar() != 0) {
        ERR("Failed to extract tar");
        return -1;
    }
    chmod("/tmp/tar", 0777);

    LOG("Bootstrapping...");
    chdir("/");
    open("/.cydia_no_stash", O_RDWR | O_CREAT);

    char bootstrap[] = "/tmp/bootstrap.tar";
    pid_t pd = 0;
    int status = 0;
    char* argv[] = {"/tmp/tar", "--preserve-permissions", "--no-overwrite-dir", "-xvf", bootstrap, NULL};
    posix_spawn(&pd, argv[0], NULL, NULL, argv, environ);
    waitpid(pd, &status, 0);
    int es = WEXITSTATUS(status);
    if (es != 0) {
        ERR("Bootstrap failed: %d", es);
        return -1;
    }
    LOG("Successufly bootstrapped.");
    return 0;
}

static int install_untether(const char* path) {
    char* untether_loc = "/wtfis/untether";
    char* untether_victim = "/usr/libexec/CrashHousekeeping";

    LOG("Untethering...");
    if (access("/usr/libexec/CrashHousekeeping_o", F_OK) != 0) {
        if (rename(untether_victim, "/usr/libexec/CrashHousekeeping_o") == 0) {
            LOG("Renamed CrashHousekeeping.");
        } else {
            ERR("Failed renaming CrashHousekeeping...");
            return -1;
        }
    }

    LOG("Creating symlinks...");
    char link_target[PATH_MAX];
    readlink(untether_victim, link_target, sizeof(link_target) - 1);
    if (!strcmp(link_target, untether_loc)) {
        LOG("Untether symlink already exists.");
    } else if (symlink(untether_loc, untether_victim) == 0) {
        LOG("Successfully installed untether.");
    } else {
        ERR("Failed to symlink %s to %s...", untether_loc, untether_victim);
        return -1;
    }

    LOG("Flushing uicache...");
    pid_t pd = 0;
    int status = 0;
    char* argv[] = {"/bin/su", "-c", "/usr/bin/uicache", "mobile", NULL};
    posix_spawn(&pd, argv[0], NULL, NULL, argv, environ);
    waitpid(pd, &status, 0);
    int es = WEXITSTATUS(status);
    if (es != 0) {
        ERR("uicache failed: %d", es);
        return -1;
    }
    return 0;
}

static int move_launch_daemons(void) {
    LOG("Moving LaunchDaemons...");

    if (mkdir_p("/Library/LaunchDaemons", 0755) != 0) {
        ERR("Failed to create /Library/LaunchDaemons: %s", strerror(errno));
        return -1;
    }

    DIR* directory = opendir("/System/Library/LaunchDaemons");
    if (!directory) {
        ERR("Failed to open /System/Library/LaunchDaemons: %s", strerror(errno));
        return -1;
    }
    struct dirent* file;
    while ((file = readdir(directory))) {
        const char* name = file->d_name;

        if (!strcmp(name, ".") || !strcmp(name, "..") || !strcmp(name, "bootps.plist") || !strcmp(name, "com.apple.CrashHousekeeping.plist") || !strcmp(name, "com.apple.MobileFileIntegrity.plist") ||
            !strcmp(name, "com.apple.mDNSResponder.plist") || !strcmp(name, "com.apple.mobile.softwareupdated.plist") || !strcmp(name, "com.apple.softwareupdateservicesd.plist") ||
            !fnmatch("com.apple.jetsamproperties.*.plist", name, 0)) {
            continue;
        }

        char source[PATH_MAX];
        char destination[PATH_MAX];
        snprintf(source, sizeof(source), "/System/Library/LaunchDaemons/%s", name);
        snprintf(destination, sizeof(destination), "/Library/LaunchDaemons/%s", name);
        LOG("Moving %s", name);
        if (rename(source, destination)) {
            ERR("Failed to move %s to %s: %s", source, destination, strerror(errno));
            closedir(directory);
            return -1;
        }
    }
    closedir(directory);

    LOG("Moving NanoLaunchDaemons...");
    if (mkdir_p("/Library/NanoLaunchDaemons", 0755) != 0) {
        ERR("Failed to create /Library/NanoLaunchDaemons: %s", strerror(errno));
        return -1;
    }
    directory = opendir("/System/Library/NanoLaunchDaemons");
    if (!directory) {
        ERR("Failed to open /System/Library/NanoLaunchDaemons: %s", strerror(errno));
        return -1;
    }
    while ((file = readdir(directory)) != NULL) {
        if (strcmp(file->d_name, ".") == 0 || strcmp(file->d_name, "..") == 0) {
            continue;
        }

        char source_path[PATH_MAX];
        char destination_path[PATH_MAX];
        snprintf(source_path, sizeof(source_path), "/System/Library/NanoLaunchDaemons/%s", file->d_name);
        snprintf(destination_path, sizeof(destination_path), "/Library/NanoLaunchDaemons/%s", file->d_name);
        LOG("Moving nld %s", file->d_name);
        if (rename(source_path, destination_path) != 0) {
            ERR("Failed to move nld %s to %s: %s", source_path, destination_path, strerror(errno));
            closedir(directory);
            return -1;
        }
    }
    closedir(directory);

    rename("/System/Library/LaunchDaemons/com.apple.mobile.softwareupdated.plist", "/System/Library/LaunchDaemons/com.apple.mobile.softwareupdated.plist_");
    rename("/System/Library/LaunchDaemons/com.apple.softwareupdateservicesd.plist", "/System/Library/LaunchDaemons/com.apple.softwareupdateservicesd.plist_");
    rename("/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist", "/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist_");
    return 0;
}

static int wtfis_setup(void) {
    LOG("Downloading com.trc.wtfisuntether_iphoneos-arm.deb...");
    char untether_deb[] = "/tmp/com.trc.wtfisuntether_iphoneos-arm.deb";
    if (copy_remote_file("wtfis/com.trc.wtfisuntether_iphoneos-arm.deb", untether_deb, 0644, 0, 0) != 0) {
        ERR("Failed to download com.trc.wtfisuntether_iphoneos-arm.deb");
        return -1;
    }

    LOG("Installing com.trc.wtfisuntether_iphoneos-arm.deb...");
    pid_t pid = 0;
    int status = 0;
    char* argv[] = {"/usr/bin/dpkg", "-i", "--force-all", untether_deb, NULL};
    posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    waitpid(pid, &status, 0);
    if (WEXITSTATUS(status) != 0) {
        ERR("Failed to install com.trc.wtfisuntether_iphoneos-arm.deb");
        return -1;
    }

    LOG("Adding our source to Cydia...");
    const char* cydia_source_dest = "/etc/apt/sources.list.d/wtfis.list";
    if (mkdir_p("/etc/apt/sources.list.d", 0755) != 0) {
        ERR("Failed to create /etc/apt/sources.list.d: %s", strerror(errno));
        return -1;
    }
    FILE* source_file = fopen(cydia_source_dest, "w");
    if (fputs("deb https://therealclarity.github.io/repo ./\n", source_file) == EOF) {
        ERR("Failed to write %s: %s", cydia_source_dest, strerror(errno));
        fclose(source_file);
        return -1;
    }
    fclose(source_file);
    return 0;
}

static bool add_sbshowapp(void) {
    bool updated = false;
    CFURLRef plist_url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8*)"/var/mobile/Library/Preferences/com.apple.springboard.plist",
                                                                 strlen("/var/mobile/Library/Preferences/com.apple.springboard.plist"), false);
    CFDataRef plist_data = NULL;
    SInt32 error_code = 0;
    Boolean status = CFURLCreateDataAndPropertiesFromResource(NULL, plist_url, &plist_data, NULL, NULL, &error_code);
    if (status && plist_data) {
        CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, plist_data, kCFPropertyListMutableContainersAndLeaves, NULL, NULL);
        if (plist && CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
            CFMutableDictionaryRef dict = (CFMutableDictionaryRef)plist;
            if (CFDictionaryContainsKey(dict, CFSTR("SBShowNonDefaultSystemApps"))) {
                LOG("Springboard plist already has SBShowNonDefaultSystemApps");
            } else {
                CFDictionarySetValue(dict, CFSTR("SBShowNonDefaultSystemApps"), kCFBooleanTrue);
                CFDataRef new_plist_data = CFPropertyListCreateData(NULL, dict, kCFPropertyListXMLFormat_v1_0, 0, NULL);
                if (new_plist_data) {
                    CFURLWriteDataAndPropertiesToResource(plist_url, new_plist_data, NULL, &error_code);
                    CFRelease(new_plist_data);
                    if (error_code == 0) {
                        LOG("Updated springboard plist");
                        updated = true;
                    } else {
                        ERR("Failed to write springboard plist, error code: %d", error_code);
                    }
                }
            }
            CFRelease(plist);
        }
        CFRelease(plist_data);
    }
    CFRelease(plist_url);
    return updated;
}

int check_bootstrap(void) {
    if (access("/.installed_wtfis", F_OK) == 0) {
        LOG("Looks like bootstrap is already installed.");
        return 0;
    }

    LOG("Patching the dyld_shared_cache...");
    int patch_dsc = haxx();
    if (patch_dsc == 0) {
        LOG("Successufly patched the dyld_shared_cache.");
        sync();
    } else if (patch_dsc == 1) {
        LOG("Dyld_shared_cache is already patched.");
        // return 1;
    } else {
        ERR("Failed to patch dyld_shared_cache.");
        return -1;
    }

    // get current executable path
    char execpath[PATH_MAX];
    uint32_t size = sizeof(execpath);
    _NSGetExecutablePath(execpath, &size);
    char* path = dirname(execpath);

    if (extract_bootstrap(path) != 0) {
        ERR("Failed to extract bootstrap.");
        return -1;
    }

    add_sbshowapp();  // return value doesn't matter

    if (wtfis_setup() != 0) {
        ERR("Failed to setup wtfis.");
        return -1;
    }
    if (install_untether(path) != 0) {
        ERR("Failed to install untether.");
        return -1;
    }
    if (move_launch_daemons() != 0) {
        ERR("Failed to move launch daemons.");
        return -1;
    }

    close(open("/.installed_wtfis", O_RDWR | O_CREAT, 0644));

    LOG("Done installing bootstrap.");
    sync();
    LOG("Rebooting...");
    wtfis_alert(CFSTR("wtfis"), "Done installing, the device will now reboot.");
    reboot(0);
    return 0;
}

#endif

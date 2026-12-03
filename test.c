#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <nfc/nfc.h>
#include "freefare.h"

nfc_context *context;
nfc_device *device;
static volatile int exit_flag = 1;

void sigint_handler(int sig)
{
    (void)sig;
    exit_flag = 0;
}

static const char *generation_to_string(enum mifare_desfire_generation gen)
{
    switch (gen)
    {
    case MIFARE_DESFIRE_D40:
        return "MIFARE DESFire D40";
    case MIFARE_DESFIRE_EV1:
        return "MIFARE DESFire EV1";
    case MIFARE_DESFIRE_EV2:
        return "MIFARE DESFire EV2";
    case MIFARE_DESFIRE_EV3:
        return "MIFARE DESFire EV3";
    default:
        return "Unknown DESFire generation";
    }
}

void reader_init()
{
    nfc_init(&context);
    if (!context)
    {
        fprintf(stderr, "Unable to init libnfc\n");
        exit(EXIT_FAILURE);
    }

    device = nfc_open(context, NULL);
    if (!device)
    {
        fprintf(stderr, "ERROR: Unable to open NFC device.\n");
        nfc_exit(context);
        exit(EXIT_FAILURE);
    }
}

void run_loop()
{
    while (exit_flag)
    {
        FreefareTag *tags = freefare_get_tags(device);

        if (tags)
        {
            for (int i = 0; tags[i]; i++)
            {
                if (freefare_get_tag_type(tags[i]) == MIFARE_DESFIRE)
                {
                    printf("----------------------------------------\n");

                    if (mifare_desfire_connect(tags[i]) == 0)
                    {
                        struct mifare_desfire_version_info version_info;
                        if (mifare_desfire_get_version(tags[i], &version_info) == 0)
                        {
                            enum mifare_desfire_generation generation = mifare_desfire_version_get_generation(&version_info);
                            printf("DESFire Version Info:\n");
                            printf("Hardware Version: %d.%d", version_info.hardware.version_major, version_info.hardware.version_minor);
                            printf(" | Software Version: %d.%d", version_info.software.version_major, version_info.software.version_minor);
                            printf(" -> %s (%d)\n", generation_to_string(generation), generation);
                        }
                        else
                        {
                            perror("Failed to get DESFire version");
                        }

                        mifare_desfire_disconnect(tags[i]);
                        printf("----------------------------------------\n");
                    }
                    else
                    {
                        perror("Failed to connect to DESFire tag");
                    }
                }
            }

            freefare_free_tags(tags);
        }

        sleep(2);
    }
}

int main(void)
{
    signal(SIGINT, sigint_handler);

    reader_init();

    printf("NFC Reader opened successfully: %s\n", nfc_device_get_name(device));
    printf("Continuously polling for DESFire cards... Press Ctrl+C to exit.\n\n");

    run_loop();

    printf("\nExiting and closing NFC reader...\n");
    nfc_close(device);
    nfc_exit(context);
    return EXIT_SUCCESS;
}
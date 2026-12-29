# SPDX-FileCopyrightText: Christian Amsüss and the aiocoap contributors
#
# SPDX-License-Identifier: MIT

import errno
import unittest

import aiocoap

from . import common
from .test_server import TestServer, TestServerBase, WithClient, WithTestServer

PSK = "the PSK key"
identity = "test-client"


class WithDTLSClient(WithClient):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        # FIXME shouldn't that only need the servernamealias?
        self.client.client_credentials.load_from_dict(
            {
                "coaps://%s/*" % self.servernamealias: {
                    "dtls": {
                        "psk": {"ascii": PSK},
                        "client-identity": {"ascii": identity},
                    }
                }
            }
        )
        self.client.client_credentials.load_from_dict(
            {
                "coaps://%s/*" % self.servernetloc: {
                    "dtls": {
                        "psk": {"ascii": PSK},
                        "client-identity": {"ascii": identity},
                    }
                }
            }
        )


class WithDTLSServer(WithTestServer):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.server.server_credentials.load_from_dict(
            {
                ":client": {
                    "dtls": {
                        "psk": {"ascii": PSK},
                        "client-identity": {"ascii": identity},
                    }
                }
            }
        )


dtls_modules = aiocoap.defaults.dtls_missing_modules()


@unittest.skipIf(
    dtls_modules or common.dtls_disabled,
    "DTLS missing modules (%s) or disabled in this environment" % (dtls_modules,),
)
class TestServerDTLS(TestServer, WithDTLSClient, WithDTLSServer):
    # as with TestServerTCP

    def build_request(self):
        request = super().build_request()
        # odd default port
        request.requested_scheme = "coaps"
        return request


@unittest.skipIf(
    dtls_modules or common.dtls_disabled,
    "DTLS missing modules (%s) or disabled in this environment" % (dtls_modules,),
)
class TestDTLSSendError(TestServerBase, WithDTLSClient, WithDTLSServer):
    def build_request(self):
        request = super().build_request()
        request.requested_scheme = "coaps"
        request.opt.uri_path = ["empty"]
        return request

    def client_connections(self):
        from aiocoap.transports.tinydtls import MessageInterfaceTinyDTLS

        for tokenmanager in self.client.request_interfaces:
            messagemanager = getattr(tokenmanager, "token_interface", None)
            interface = getattr(messagemanager, "message_interface", None)
            if isinstance(interface, MessageInterfaceTinyDTLS):
                return list(interface._pool.values())
        return []

    async def test_unreachable_after_connecting(self):
        """Datagrams to an established peer start failing, as when the route
        to it goes away: the request fails, and the next one gets a new
        connection."""
        response = await self.client.request(self.build_request()).response
        self.assertEqual(response.code, aiocoap.CONTENT)

        (connection,) = self.client_connections()
        transport = connection._transport
        protocol = transport.get_protocol()

        def unreachable(data, addr=None):
            # what asyncio does when sendto raises: report it to the protocol
            # right away, from inside sendto
            protocol.error_received(
                OSError(errno.ENETUNREACH, "Network is unreachable")
            )

        transport.sendto = unreachable

        with self.assertRaises(aiocoap.error.NetworkError):
            await self.client.request(self.build_request()).response

        response = await self.client.request(self.build_request()).response
        self.assertEqual(response.code, aiocoap.CONTENT)


del TestServer

if __name__ == "__main__":
    # due to the imports, you'll need to run this as `python3 -m tests.test_server`
    common.run_fixture_as_standalone_server(WithDTLSServer)

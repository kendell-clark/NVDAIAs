
# -*- coding: UTF-8 -*-
# NVDAIAs - Linux encryption backend.
# This file is covered by the GNU General Public License, version 2.

import os
import threading

import dbus
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_SERVICE = "org.freedesktop.secrets"
_PREFIX = b"NVDALNX1"
_ATTRIBUTES = {
	"application": "NVDAIAs",
	"purpose": "encryption-key",
}


class LinuxCryptoError(RuntimeError):
	pass


class LinuxCodec:
	_lock = threading.RLock()
	_key = None

	def _getKey(self, create=False):
		with self._lock:
			if LinuxCodec._key is not None:
				return LinuxCodec._key

			bus = dbus.SessionBus()
			service = dbus.Interface(
				bus.get_object(
					_SERVICE,
					"/org/freedesktop/secrets",
				),
				_SERVICE.replace(
					"freedesktop.secrets",
					"freedesktop.Secret.Service",
				),
			)

			_, sessionPath = service.OpenSession(
				"plain",
				dbus.String("", variant_level=1),
			)

			session = dbus.Interface(
				bus.get_object(_SERVICE, sessionPath),
				"org.freedesktop.Secret.Session",
			)

			try:
				attributes = dbus.Dictionary(
					_ATTRIBUTES, signature="ss"
				)

				unlocked, locked = service.SearchItems(
					attributes
				)

				if locked or len(unlocked) > 1:
					raise LinuxCryptoError(
						"Encryption key is locked or ambiguous."
					)

				if unlocked:
					item = dbus.Interface(
						bus.get_object(
							_SERVICE, unlocked[0]
						),
						"org.freedesktop.Secret.Item",
					)

					secret = item.GetSecret(sessionPath)
					key = bytes(secret[2])

				elif not create:
					raise LinuxCryptoError(
						"Encryption key was not found."
					)

				else:
					collectionPath = service.ReadAlias(
						"default"
					)

					if str(collectionPath) == "/":
						raise LinuxCryptoError(
							"No default keyring is available."
						)

					collectionObject = bus.get_object(
						_SERVICE, collectionPath
					)

					properties = dbus.Interface(
						collectionObject,
						"org.freedesktop.DBus.Properties",
					)

					if properties.Get(
						"org.freedesktop.Secret.Collection",
						"Locked",
					):
						raise LinuxCryptoError(
							"The default keyring is locked."
						)

					collection = dbus.Interface(
						collectionObject,
						"org.freedesktop.Secret.Collection",
					)

					key = os.urandom(32)

					itemProperties = dbus.Dictionary(
						{
							"org.freedesktop.Secret.Item.Label":
								"NVDAIAs encryption key",
							"org.freedesktop.Secret.Item.Attributes":
								attributes,
						},
						signature="sv",
					)

					secret = dbus.Struct(
						(
							sessionPath,
							dbus.ByteArray(b""),
							dbus.ByteArray(key),
							"application/octet-stream",
						),
						signature="oayays",
					)

					itemPath, prompt = collection.CreateItem(
						itemProperties,
						secret,
						False,
					)

					if str(prompt) != "/" or str(itemPath) == "/":
						raise LinuxCryptoError(
							"Keyring authorization is required."
						)

				if len(key) != 32:
					raise LinuxCryptoError(
						"Invalid encryption key."
					)

				LinuxCodec._key = key
				return key

			finally:
				session.Close()

	def protect(self, data):
		key = self._getKey(create=True)
		nonce = os.urandom(12)
		ciphertext = AESGCM(key).encrypt(
			nonce, data, _PREFIX
		)
		return _PREFIX + nonce + ciphertext

	def unprotect(self, data):
		if not data.startswith(_PREFIX):
			raise LinuxCryptoError(
				"Unrecognized encrypted data format."
			)

		key = self._getKey(create=False)
		offset = len(_PREFIX)
		nonce = data[offset:offset + 12]
		ciphertext = data[offset + 12:]

		return AESGCM(key).decrypt(
			nonce, ciphertext, _PREFIX
		)


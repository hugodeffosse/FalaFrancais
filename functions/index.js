const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore } = require("firebase-admin/firestore");
const { defineString } = require("firebase-functions/params");
const { HttpsError, onCall } = require("firebase-functions/v2/https");

initializeApp();

const adminUid = defineString("ADMIN_UID");

exports.deleteUserAccount = onCall(async (request) => {
  if (!request.auth) {
    throw new HttpsError("unauthenticated", "Faça login para excluir uma conta.");
  }

  const targetUid = request.data?.targetUid;
  if (typeof targetUid !== "string" || !targetUid.trim() || targetUid !== targetUid.trim() || targetUid.length > 128) {
    throw new HttpsError("invalid-argument", "UID de usuário inválido.");
  }

  const callerUid = request.auth.uid;
  const isAdmin = callerUid === adminUid.value();
  if (!isAdmin && callerUid !== targetUid) {
    throw new HttpsError("permission-denied", "Você só pode excluir sua própria conta.");
  }

  const authTime = request.auth.token.auth_time;
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(authTime) || now < authTime || now - authTime > 600) {
    throw new HttpsError("failed-precondition", "Faça login novamente antes de excluir uma conta.");
  }

  await getAuth().deleteUser(targetUid);

  const firestore = getFirestore();
  const batch = firestore.batch();
  batch.delete(firestore.collection("users").doc(targetUid));
  batch.delete(firestore.collection("public_profiles").doc(targetUid));
  await batch.commit();

  return { uid: targetUid, deleted: true };
});

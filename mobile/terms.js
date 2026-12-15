// terms.js
//
// Consent-screen copy. Bumping TERMS_VERSION (and therefore TERMS_KEY)
// forces every user — even ones who already accepted an older version —
// to see and re-accept the screen once, the next time they open the app.
//
// The legal body text below is the author-provided Hebrew original
// (`he`). The `en`/`ru`/`fr`/`ar` bodies are translations of it; each
// states that the Hebrew original prevails, because a mistranslated
// clause (limitation of liability, indemnification, governing law) could
// otherwise change its legal meaning. A slot set to null falls back to
// the Hebrew original.

export const TERMS_VERSION = 'v1';
export const TERMS_KEY = `terms_accepted_${TERMS_VERSION}`;
export const TERMS_UPDATED_DATE = '16/11/2026';

const TERMS_BODY_HE = `לפני השימוש באפליקציה, אנא קרא/י בעיון את התנאים הבאים. שימוש באפליקציה מהווה הסכמה מלאה לכל האמור להלן.

1. מהות השירות
Verify הינה אפליקציה המספקת הערכה ראשונית וטכנית בלבד לגבי מידת הסיכון הפוטנציאלי של קישור (URL). ההערכה מבוססת על שילוב של בדיקה מול מאגרי מידע חיצוניים של גורמים שלישיים (בין היתר Google Web Risk), ניתוח היוריסטי אוטומטי של מבנה הקישור, וכאשר מודבקת הודעה שלמה — ניתוח אוטומטי של נוסח ההודעה, המתבצע על המכשיר. האפליקציה אינה בודקת את תוכן האתר בפועל, ואינה מהווה מערכת אבטחת מידע מקצועית.

2. אין התחייבות לדיוק
הבדיקה עשויה להניב תוצאה שגויה בשני הכיוונים:
(א) לסמן קישור כ"בטוח" או "לא ודאי" כאשר בפועל מדובר בקישור מסוכן — למשל קישור פישינג חדש שטרם דווח למאגרי המידע, אתר לגיטימי שנפרץ, או קישור המיועד באופן ממוקד וספציפי כלפי המשתמש.
(ב) לסמן קישור כ"מסוכן" או "לא ודאי" כאשר בפועל מדובר בקישור תקין.
מפתח האפליקציה אינו מתחייב, במפורש או במשתמע, לדיוק, שלמות, עדכניות או אמינות התוצאה המוצגת, בכל דרך שהיא.

3. האפליקציה היא כלי עזר בלבד
האפליקציה נועדה לשמש ככלי עזר משלים לשיקול הדעת של המשתמש, ואינה תחליף לזהירות בסיסית, בדיקה עצמאית, או להימנעות מלחיצה על קישורים ממקורות לא מוכרים. ההחלטה הסופית האם ללחוץ על קישור, להזין פרטים באתר, או לבצע כל פעולה אחרת, נתונה באחריותו הבלעדית והמלאה של המשתמש בלבד.

4. הגבלת אחריות
האפליקציה מסופקת "כפי שהיא" (AS IS) ו"כפי שזמינה" (AS AVAILABLE), ללא כל אחריות מכל סוג שהוא, מפורשת או משתמעת. מפתח האפליקציה, לרבות כל מי מטעמו, לא יישא באחריות לכל נזק — ישיר, עקיף, מיוחד, תוצאתי, או אחר — לרבות אך לא רק: אובדן כספי, גניבת זהות, גניבת מידע, נזק לציוד, או כל נזק אחר, שייגרם כתוצאה משימוש או הסתמכות על האפליקציה, לרבות כתוצאה מטעות בהערכת קישור כלשהו, בין אם הנזק נגרם עקב תקלה באפליקציה, בשירותי צד שלישי שעליהם היא מסתמכת, ובין אם מכל סיבה אחרת.

5. שיפוי
המשתמש מסכים לשפות ולפצות את מפתח האפליקציה בגין כל תביעה, דרישה, נזק או הוצאה (לרבות שכר טרחת עורך דין), הנובעים משימושו באפליקציה או מהפרת תקנון זה.

6. שירותי צד שלישי
האפליקציה משתמשת בשירות Google Web Risk API לבדיקת קישורים מול מאגרי מידע חיצוניים. השימוש בשירות זה כפוף לתנאי השימוש ומדיניות הפרטיות של Google, ומפתח האפליקציה אינו אחראי לזמינות, דיוק, או תקינות השירותים של צדדים שלישיים.

7. פרטיות
האפליקציה אינה שומרת את תוכן הקישורים שנבדקים על ידי המשתמשים לצורך זיהוי אישי, ואינה אוספת מידע מזהה מעבר לנדרש לצורך תפעול טכני בסיסי של השירות ומדדים סטטיסטיים אנונימיים (כגון כמות בדיקות כוללת). כאשר מודבקת הודעה שלמה, טקסט ההודעה נקרא על המכשיר בלבד ואינו נשלח לשרת; לשרת נשלחים רק מזהים כלליים (כגון שם הגוף שההודעה מתיימרת להגיע ממנו וסוג הניסוח שזוהה), כמפורט במדיניות הפרטיות.

8. שינויים בתקנון
מפתח האפליקציה רשאי לעדכן תקנון זה מעת לעת. המשך השימוש באפליקציה לאחר עדכון כאמור מהווה הסכמה לתנאים המעודכנים.

9. דין וסמכות שיפוט
על תקנון זה יחולו דיני מדינת ישראל בלבד, וסמכות השיפוט הבלעדית בכל מחלוקת הנוגעת לתקנון זה או לשימוש באפליקציה תהא נתונה לבתי המשפט המוסמכים במדינת ישראל.

10. אישור
בלחיצה על "קראתי ואני מסכים/ה" ובהמשך השימוש באפליקציה, אני מאשר/ת כי קראתי, הבנתי ואני מסכים/ה לכל האמור לעיל.`;

// Translations of the Hebrew original. Each one opens with a clause saying
// the Hebrew text prevails if they differ, so a translation slip can't
// change what the user agreed to. Still worth a human legal review.
const TERMS_BODY_EN = `This translation is provided for convenience. If it differs from the Hebrew original, the Hebrew original prevails.

Before using the app, please read the following terms carefully. Using the app constitutes full acceptance of everything stated below.

1. The service
Verify is an app that provides only an initial, technical assessment of the potential risk of a link (URL). The assessment combines a check against external third-party databases (including Google Web Risk), an automatic heuristic analysis of the link's structure, and — when a whole message is pasted — an automatic analysis of the message's wording, performed on the device. The app does not inspect the actual content of the website and is not a professional information-security system.

2. No guarantee of accuracy
The check may produce a wrong result in either direction:
(a) It may mark a link as "safe" or "uncertain" when it is in fact dangerous — for example, a new phishing link not yet reported to the databases, a legitimate site that has been hacked, or a link targeted specifically at the user.
(b) It may mark a link as "dangerous" or "uncertain" when it is in fact harmless.
The app's developer makes no commitment, express or implied, as to the accuracy, completeness, timeliness or reliability of the result shown, in any way.

3. The app is an aid only
The app is meant to complement the user's own judgment. It does not replace basic caution, independent checking, or avoiding links from unknown sources. The final decision whether to click a link, enter details on a website or take any other action rests solely and entirely with the user.

4. Limitation of liability
The app is provided "AS IS" and "AS AVAILABLE", without any warranty of any kind, express or implied. The app's developer, including anyone acting on the developer's behalf, shall not be liable for any damage — direct, indirect, special, consequential or other — including but not limited to financial loss, identity theft, data theft, damage to equipment or any other damage, caused by using or relying on the app, including as a result of an error in assessing any link, whether the damage is caused by a fault in the app, in third-party services it relies on, or for any other reason.

5. Indemnification
The user agrees to indemnify and compensate the app's developer for any claim, demand, damage or expense (including attorney's fees) arising from the user's use of the app or breach of these terms.

6. Third-party services
The app uses the Google Web Risk API to check links against external databases. Use of this service is subject to Google's terms of service and privacy policy, and the app's developer is not responsible for the availability, accuracy or proper functioning of third-party services.

7. Privacy
The app does not store the content of the links users check for the purpose of personal identification, and does not collect identifying information beyond what is needed for basic technical operation of the service and anonymous statistics (such as the total number of checks). When a whole message is pasted, the message text is read on the device only and is not sent to the server; only general identifiers are sent to the server (such as the name of the body the message claims to come from and the type of wording detected), as detailed in the privacy policy.

8. Changes to these terms
The app's developer may update these terms from time to time. Continued use of the app after such an update constitutes acceptance of the updated terms.

9. Governing law and jurisdiction
These terms are governed solely by the laws of the State of Israel, and the competent courts of the State of Israel shall have exclusive jurisdiction over any dispute concerning these terms or the use of the app.

10. Acceptance
By tapping "I have read and agree" and continuing to use the app, I confirm that I have read, understood and agree to everything stated above.`;

const TERMS_BODY_RU = `Этот перевод предоставлен для удобства. В случае расхождений преимущественную силу имеет оригинал на иврите.

Перед использованием приложения внимательно прочитайте следующие условия. Использование приложения означает полное согласие со всем изложенным ниже.

1. Суть сервиса
Verify — приложение, которое даёт лишь предварительную техническую оценку возможного риска ссылки (URL). Оценка сочетает проверку по внешним базам данных третьих сторон (в том числе Google Web Risk), автоматический эвристический анализ структуры ссылки, а если вставлено целое сообщение — автоматический анализ его текста, выполняемый на устройстве. Приложение не проверяет фактическое содержимое сайта и не является профессиональной системой информационной безопасности.

2. Отсутствие гарантии точности
Проверка может дать ошибочный результат в обе стороны:
(а) отметить ссылку как «безопасную» или «неопределённую», когда на самом деле она опасна — например, новую фишинговую ссылку, ещё не попавшую в базы данных, взломанный легитимный сайт или ссылку, нацеленную лично на пользователя;
(б) отметить ссылку как «опасную» или «неопределённую», когда на самом деле она безвредна.
Разработчик приложения не даёт никаких обязательств, явных или подразумеваемых, относительно точности, полноты, актуальности или надёжности показанного результата.

3. Приложение — лишь вспомогательный инструмент
Приложение дополняет собственное суждение пользователя и не заменяет базовой осторожности, самостоятельной проверки или отказа от переходов по ссылкам из неизвестных источников. Окончательное решение — переходить ли по ссылке, вводить ли данные на сайте или совершать любое другое действие — принимает исключительно и полностью сам пользователь.

4. Ограничение ответственности
Приложение предоставляется «как есть» (AS IS) и «по мере доступности» (AS AVAILABLE), без каких-либо гарантий, явных или подразумеваемых. Разработчик приложения, а также любые лица, действующие от его имени, не несут ответственности за любой ущерб — прямой, косвенный, особый, последующий или иной, — включая, помимо прочего, финансовые потери, кражу личности, кражу данных, повреждение оборудования или любой другой ущерб, причинённый использованием приложения или доверием к нему, в том числе в результате ошибки в оценке какой-либо ссылки, — независимо от того, вызван ли ущерб сбоем приложения, сторонних сервисов, на которые оно опирается, или любой другой причиной.

5. Возмещение
Пользователь соглашается возместить и компенсировать разработчику приложения любые претензии, требования, ущерб или расходы (включая гонорары адвокатов), возникшие в связи с использованием им приложения или нарушением настоящих условий.

6. Сторонние сервисы
Приложение использует Google Web Risk API для проверки ссылок по внешним базам данных. Использование этого сервиса регулируется условиями использования и политикой конфиденциальности Google, и разработчик приложения не несёт ответственности за доступность, точность или исправность сторонних сервисов.

7. Конфиденциальность
Приложение не сохраняет содержимое проверяемых ссылок с целью идентификации личности и не собирает идентифицирующую информацию сверх необходимого для базовой технической работы сервиса и анонимной статистики (например, общего числа проверок). Если вставлено целое сообщение, его текст читается только на устройстве и не отправляется на сервер; на сервер отправляются лишь общие идентификаторы (например, название организации, от имени которой якобы написано сообщение, и тип обнаруженной формулировки), как подробно описано в политике конфиденциальности.

8. Изменение условий
Разработчик приложения может время от времени обновлять настоящие условия. Продолжение использования приложения после такого обновления означает согласие с обновлёнными условиями.

9. Применимое право и подсудность
Настоящие условия регулируются исключительно законодательством Государства Израиль, и исключительная подсудность любых споров, связанных с настоящими условиями или использованием приложения, принадлежит компетентным судам Государства Израиль.

10. Подтверждение
Нажимая «Я прочитал(а) и согласен(на)» и продолжая пользоваться приложением, я подтверждаю, что прочитал(а), понял(а) и согласен(на) со всем изложенным выше.`;

const TERMS_BODY_FR = `Cette traduction est fournie pour plus de commodité. En cas de divergence, l'original en hébreu prévaut.

Avant d'utiliser l'application, veuillez lire attentivement les conditions suivantes. L'utilisation de l'application vaut acceptation pleine et entière de tout ce qui suit.

1. Nature du service
Verify est une application qui fournit uniquement une évaluation initiale et technique du risque potentiel d'un lien (URL). Cette évaluation combine une vérification auprès de bases de données externes de tiers (notamment Google Web Risk), une analyse heuristique automatique de la structure du lien et — lorsqu'un message entier est collé — une analyse automatique de la formulation du message, effectuée sur l'appareil. L'application n'examine pas le contenu réel du site et ne constitue pas un système professionnel de sécurité informatique.

2. Absence de garantie d'exactitude
La vérification peut produire un résultat erroné dans les deux sens :
(a) indiquer un lien comme « sûr » ou « incertain » alors qu'il est en réalité dangereux — par exemple un nouveau lien d'hameçonnage pas encore signalé aux bases de données, un site légitime piraté ou un lien ciblant spécifiquement l'utilisateur ;
(b) indiquer un lien comme « dangereux » ou « incertain » alors qu'il est en réalité inoffensif.
Le développeur de l'application ne prend aucun engagement, exprès ou implicite, quant à l'exactitude, l'exhaustivité, l'actualité ou la fiabilité du résultat affiché, de quelque manière que ce soit.

3. L'application n'est qu'un outil d'aide
L'application complète le jugement de l'utilisateur. Elle ne remplace ni la prudence élémentaire, ni une vérification indépendante, ni le fait d'éviter les liens de sources inconnues. La décision finale de cliquer sur un lien, de saisir des informations sur un site ou d'effectuer toute autre action relève de la seule et entière responsabilité de l'utilisateur.

4. Limitation de responsabilité
L'application est fournie « EN L'ÉTAT » (AS IS) et « SELON DISPONIBILITÉ » (AS AVAILABLE), sans aucune garantie de quelque nature que ce soit, expresse ou implicite. Le développeur de l'application, ainsi que toute personne agissant pour son compte, ne saurait être tenu responsable de tout dommage — direct, indirect, spécial, consécutif ou autre — y compris, sans s'y limiter, une perte financière, une usurpation d'identité, un vol de données, des dommages matériels ou tout autre préjudice, résultant de l'utilisation de l'application ou de la confiance qui lui est accordée, y compris du fait d'une erreur dans l'évaluation d'un lien, que le dommage soit dû à une défaillance de l'application, des services tiers sur lesquels elle s'appuie, ou à toute autre cause.

5. Indemnisation
L'utilisateur accepte d'indemniser et de dédommager le développeur de l'application pour toute réclamation, demande, dommage ou dépense (y compris les honoraires d'avocat) découlant de son utilisation de l'application ou de la violation des présentes conditions.

6. Services tiers
L'application utilise l'API Google Web Risk pour vérifier les liens auprès de bases de données externes. L'utilisation de ce service est soumise aux conditions d'utilisation et à la politique de confidentialité de Google, et le développeur de l'application n'est pas responsable de la disponibilité, de l'exactitude ou du bon fonctionnement des services tiers.

7. Confidentialité
L'application ne conserve pas le contenu des liens vérifiés par les utilisateurs à des fins d'identification personnelle et ne collecte pas d'informations identifiantes au-delà de ce qui est nécessaire au fonctionnement technique de base du service et à des statistiques anonymes (comme le nombre total de vérifications). Lorsqu'un message entier est collé, son texte est lu uniquement sur l'appareil et n'est pas envoyé au serveur ; seuls des identifiants généraux sont envoyés au serveur (comme le nom de l'organisme dont le message prétend émaner et le type de formulation détectée), comme détaillé dans la politique de confidentialité.

8. Modification des conditions
Le développeur de l'application peut mettre à jour les présentes conditions de temps à autre. La poursuite de l'utilisation de l'application après une telle mise à jour vaut acceptation des conditions mises à jour.

9. Droit applicable et juridiction
Les présentes conditions sont régies exclusivement par le droit de l'État d'Israël, et les tribunaux compétents de l'État d'Israël ont compétence exclusive pour tout litige relatif aux présentes conditions ou à l'utilisation de l'application.

10. Acceptation
En appuyant sur « J'ai lu et j'accepte » et en continuant à utiliser l'application, je confirme avoir lu, compris et accepté tout ce qui précède.`;

const TERMS_BODY_AR = `هذه الترجمة مقدَّمة للتسهيل فقط. في حال وجود اختلاف، يسري النص الأصلي باللغة العبرية.

قبل استخدام التطبيق، يُرجى قراءة الشروط التالية بعناية. يُعدّ استخدام التطبيق موافقةً تامة على كل ما يرد أدناه.

1. طبيعة الخدمة
Verify تطبيق يقدّم تقييمًا أوليًا وتقنيًا فقط لمدى الخطر المحتمل لرابط (URL). يجمع التقييم بين فحص الرابط في قواعد بيانات خارجية لأطراف ثالثة (ومنها Google Web Risk)، وتحليل استدلالي آلي لبنية الرابط، و— عند لصق رسالة كاملة — تحليل آلي لصياغة الرسالة يجري على الجهاز. لا يفحص التطبيق المحتوى الفعلي للموقع، ولا يُعدّ نظامًا مهنيًا لأمن المعلومات.

2. لا ضمان للدقة
قد يُعطي الفحص نتيجة خاطئة في كلا الاتجاهين:
(أ) قد يصنّف رابطًا على أنه "آمن" أو "غير مؤكد" وهو في الواقع خطير — مثل رابط تصيّد جديد لم يُبلَّغ عنه بعد لقواعد البيانات، أو موقع شرعي تعرّض للاختراق، أو رابط موجّه خصيصًا إلى المستخدم.
(ب) قد يصنّف رابطًا على أنه "خطير" أو "غير مؤكد" وهو في الواقع سليم.
لا يلتزم مطوّر التطبيق، صراحةً أو ضمنًا، بدقة النتيجة المعروضة أو اكتمالها أو حداثتها أو موثوقيتها، بأي شكل من الأشكال.

3. التطبيق أداة مساعدة فقط
صُمّم التطبيق ليكمّل تقدير المستخدم، ولا يحلّ محل الحذر الأساسي أو الفحص المستقل أو الامتناع عن فتح روابط من مصادر غير معروفة. القرار النهائي بشأن الضغط على رابط أو إدخال بيانات في موقع أو القيام بأي إجراء آخر يقع على عاتق المستخدم وحده وبالكامل.

4. تحديد المسؤولية
يُقدَّم التطبيق "كما هو" (AS IS) و"حسب التوفّر" (AS AVAILABLE)، دون أي ضمان من أي نوع، صريحًا كان أو ضمنيًا. لا يتحمّل مطوّر التطبيق، ولا أي شخص يعمل نيابةً عنه، المسؤولية عن أي ضرر — مباشر أو غير مباشر أو خاص أو تبعي أو غير ذلك — بما في ذلك على سبيل المثال لا الحصر: الخسارة المالية، أو سرقة الهوية، أو سرقة البيانات، أو الضرر بالأجهزة، أو أي ضرر آخر ينجم عن استخدام التطبيق أو الاعتماد عليه، بما في ذلك نتيجة خطأ في تقييم أي رابط، سواء نتج الضرر عن عطل في التطبيق أو في خدمات الأطراف الثالثة التي يعتمد عليها أو لأي سبب آخر.

5. التعويض
يوافق المستخدم على تعويض مطوّر التطبيق عن أي مطالبة أو طلب أو ضرر أو نفقة (بما في ذلك أتعاب المحاماة) تنشأ عن استخدامه للتطبيق أو عن خرقه لهذه الشروط.

6. خدمات الأطراف الثالثة
يستخدم التطبيق Google Web Risk API لفحص الروابط في قواعد بيانات خارجية. يخضع استخدام هذه الخدمة لشروط الاستخدام وسياسة الخصوصية الخاصة بـ Google، ولا يتحمّل مطوّر التطبيق المسؤولية عن توفّر خدمات الأطراف الثالثة أو دقتها أو سلامة عملها.

7. الخصوصية
لا يحتفظ التطبيق بمحتوى الروابط التي يفحصها المستخدمون بغرض التعرّف الشخصي، ولا يجمع معلومات تعريفية تتجاوز ما يلزم للتشغيل التقني الأساسي للخدمة ولإحصاءات مجهولة الهوية (مثل العدد الإجمالي للفحوصات). عند لصق رسالة كاملة، يُقرأ نص الرسالة على الجهاز فقط ولا يُرسَل إلى الخادم؛ ولا يُرسَل إلى الخادم سوى معرّفات عامة (مثل اسم الجهة التي تدّعي الرسالة أنها صادرة عنها ونوع الصياغة التي اكتُشفت)، كما هو مفصّل في سياسة الخصوصية.

8. تعديل الشروط
يجوز لمطوّر التطبيق تحديث هذه الشروط من حين لآخر. ويُعدّ الاستمرار في استخدام التطبيق بعد هذا التحديث موافقةً على الشروط المحدَّثة.

9. القانون الواجب التطبيق والاختصاص القضائي
تخضع هذه الشروط حصريًا لقوانين دولة إسرائيل، وتكون المحاكم المختصة في دولة إسرائيل وحدها صاحبة الاختصاص في أي نزاع يتعلق بهذه الشروط أو باستخدام التطبيق.

10. الإقرار
بالضغط على "قرأت وأوافق" ومواصلة استخدام التطبيق، أُقرّ بأنني قرأت كل ما ورد أعلاه وفهمته وأوافق عليه.`;

const TERMS_BODY = {
  he: TERMS_BODY_HE,
  en: TERMS_BODY_EN,
  ru: TERMS_BODY_RU,
  fr: TERMS_BODY_FR,
  ar: TERMS_BODY_AR,
};

// Returns the terms body for `lang`, falling back to the Hebrew original
// (and reporting that fallback happened) when no reviewed translation
// exists yet for that language.
export function getTermsBody(lang) {
  const translated = TERMS_BODY[lang];
  return {
    text: translated || TERMS_BODY_HE,
    isFallback: !translated,
  };
}

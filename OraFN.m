// OraFN - redirection iOS (Fortnite 8.51, CL-6165369).
// Le jeu iOS passe par NSURLSession / NSMutableURLRequest (pas curl) : on remplace
// a la volee l'hote des URL Epic par la back-end OraFN, et on accepte tous les
// certificats TLS (SSL bypass). Aucune adresse memoire : marche sans offsets.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSString *const kBackend = @"http://178.239.114.248:3551";

// Domaines Epic a rediriger (le CDN download.epicgames.com reste chez Epic :
// c'est la que le jeu telecharge ses donnees).
static BOOL OraShouldRedirect(NSString *host) {
    if (host.length == 0) return NO;
    host = host.lowercaseString;
    static NSArray<NSString *> *domains;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        domains = @[ @"game-social.epicgames.com", @"ol.epicgames.com", @"ol.epicgames.net",
                     @"on.epicgames.com", @"ak.epicgames.com", @"epicgames.dev" ];
    });
    for (NSString *d in domains) {
        if ([host isEqualToString:d] || [host hasSuffix:[@"." stringByAppendingString:d]]) return YES;
    }
    return NO;
}

static NSURL *OraRewrite(NSURL *url) {
    if (!url || !OraShouldRedirect(url.host)) return url;
    NSURLComponents *src = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSURLComponents *dst = [NSURLComponents componentsWithString:kBackend];
    dst.percentEncodedPath = src.percentEncodedPath.length ? src.percentEncodedPath : @"/";
    dst.percentEncodedQuery = src.percentEncodedQuery;
    NSURL *out = dst.URL ?: url;
    NSLog(@"[OraFN] %@ -> %@", url.absoluteString, out.absoluteString);
    return out;
}

static void OraSwizzle(Class cls, SEL sel, IMP newImp, IMP *orig) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) { NSLog(@"[OraFN] methode absente: %@", NSStringFromSelector(sel)); return; }
    *orig = method_setImplementation(m, newImp);
}

// -[NSURLRequest initWithURL:cachePolicy:timeoutInterval:] (initialiseur de base)
static IMP orig_init;
static id hook_init(id self, SEL _cmd, NSURL *url, NSURLRequestCachePolicy p, NSTimeInterval t) {
    return ((id (*)(id, SEL, NSURL *, NSURLRequestCachePolicy, NSTimeInterval))orig_init)(self, _cmd, OraRewrite(url), p, t);
}

// -[NSMutableURLRequest setURL:]
static IMP orig_setURL;
static void hook_setURL(id self, SEL _cmd, NSURL *url) {
    ((void (*)(id, SEL, NSURL *))orig_setURL)(self, _cmd, OraRewrite(url));
}

// SSL bypass : toute demande d'authentification serveur est acceptee.
static NSMutableDictionary<NSString *, NSValue *> *origChallenges; // classe -> IMP d'origine
static IMP OraOrigChallenge(id self) {
    for (Class c = object_getClass(self); c; c = class_getSuperclass(c)) {
        NSValue *v = origChallenges[NSStringFromClass(c)];
        if (v) return (IMP)v.pointerValue;
    }
    return NULL;
}
static void hook_challenge(id self, SEL _cmd, NSURLSession *s, NSURLSessionTask *task,
                           NSURLAuthenticationChallenge *ch,
                           void (^done)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
    if ([ch.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        done(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:ch.protectionSpace.serverTrust]);
        return;
    }
    IMP orig = OraOrigChallenge(self);
    if (orig)
        ((void (*)(id, SEL, NSURLSession *, NSURLSessionTask *, NSURLAuthenticationChallenge *, id))orig)(self, _cmd, s, task, ch, done);
    else
        done(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}

__attribute__((constructor)) static void OraInit(void) {
    @autoreleasepool {
        OraSwizzle([NSURLRequest class], @selector(initWithURL:cachePolicy:timeoutInterval:), (IMP)hook_init, &orig_init);
        OraSwizzle([NSMutableURLRequest class], @selector(setURL:), (IMP)hook_setURL, &orig_setURL);

        // Delegates de session du jeu qui gerent les challenges TLS.
        SEL ch = @selector(URLSession:task:didReceiveChallenge:completionHandler:);
        origChallenges = [NSMutableDictionary new];
        unsigned int n = 0;
        Class *classes = objc_copyClassList(&n);
        for (unsigned int i = 0; i < n; i++) {
            Method m = class_getInstanceMethod(classes[i], ch);
            if (m && class_getSuperclass(classes[i]) && !class_getInstanceMethod(class_getSuperclass(classes[i]), ch)) {
                IMP orig = method_setImplementation(m, (IMP)hook_challenge);
                origChallenges[NSStringFromClass(classes[i])] = [NSValue valueWithPointer:(const void *)orig];
                NSLog(@"[OraFN] SSL bypass sur %s", class_getName(classes[i]));
            }
        }
        free(classes);
        NSLog(@"[OraFN] redirection active vers %@", kBackend);
    }
}
